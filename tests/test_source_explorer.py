import hashlib
import io
import json
import pathlib
import shutil
import subprocess
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import unittest
import unittest.mock
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
LOWKEY = ROOT / "lowkey"
if str(LOWKEY) not in sys.path:
    sys.path.insert(0, str(LOWKEY))

from source_index import build_source_index
from source_link import main
import source_explorer
import protocol_graph
from source_explorer import (
    build_explorer_model,
    create_explorer_server,
    extract_source_archive,
    render_explorer_document,
    render_explorer_html,
    validate_github_url,
    write_uploaded_files,
)


class ProtocolExplorerTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.temporary.name)
        (self.root / "src").mkdir()
        (self.root / "foundry.toml").write_text(
            '[profile.default]\nsrc = "src"\nlibs = ["lib"]\n',
            encoding="utf-8",
        )
        (self.root / "src" / "Math.sol").write_text(
            """
            // SPDX-License-Identifier: MIT
            pragma solidity ^0.8.20;
            library Math {
                function add(uint256 value, uint256 amount) internal pure returns (uint256) {
                    return value + amount;
                }
            }
            """,
            encoding="utf-8",
        )
        (self.root / "src" / "IRouter.sol").write_text(
            """
            // SPDX-License-Identifier: MIT
            pragma solidity ^0.8.20;
            interface IRouter {
                function pluginTransfer(address account, address token, uint256 amount) external;
            }
            """,
            encoding="utf-8",
        )
        (self.root / "src" / "Protocol.sol").write_text(
            """
            // SPDX-License-Identifier: MIT
            pragma solidity ^0.8.20;
            import "./Math.sol";
            import "./IRouter.sol";

            contract Protocol {
                using Math for uint256;
                IRouter public router;
                mapping(address => uint256) public balances;
                uint256 public totalDeposited;

                function calculate(uint256 value) external pure returns (uint256) {
                    return value.add(1);
                }

                function route(address account, address token, uint256 amount) external {
                    router.pluginTransfer(account, token, amount);
                }

                function deposit() external payable {
                    balances[msg.sender] += msg.value;
                    totalDeposited += msg.value;
                }

                function withdraw(uint256 amount) external {
                    require(balances[msg.sender] >= amount, "insufficient");
                    balances[msg.sender] -= amount;
                    (bool ok,) = payable(msg.sender).call{value: amount}("");
                    require(ok, "transfer failed");
                }
            }
            """,
            encoding="utf-8",
        )
        self.index = build_source_index(self.root, use_cache=False)
        self.model = build_explorer_model(self.index, root=self.root)

    def tearDown(self):
        self.temporary.cleanup()

    def test_source_index_keeps_excluded_dependency_directory_coverage(self):
        self.assertIn("excluded_directories", self.index["inventory"])
        self.assertIsInstance(self.index["inventory"]["excluded_directories"], list)
        self.assertEqual(self.model["inventory"]["excluded_directories"], self.index["inventory"]["excluded_directories"])

    def test_model_preserves_all_declaration_kinds_and_function_ownership(self):
        declarations = [n for n in self.model["nodes"] if n["type"] == "declaration"]
        by_label = {n["label"]: n for n in declarations}
        self.assertIn("Protocol", by_label)
        self.assertIn("IRouter", by_label)
        self.assertIn("Math", by_label)
        self.assertEqual(by_label["IRouter"]["declaration_kind"], "interface")
        self.assertEqual(by_label["Math"]["declaration_kind"], "library")

        interface_methods = [
            n for n in self.model["nodes"]
            if n["type"] == "function" and n["label"].startswith("IRouter.pluginTransfer")
        ]
        self.assertEqual(len(interface_methods), 1)
        self.assertEqual(interface_methods[0]["contract_id"], by_label["IRouter"]["id"])
        self.assertEqual(self.model["schema_version"], 2)

    def test_model_preserves_library_calls_and_declared_interface_calls(self):
        library_edges = [e for e in self.model["edges"] if e["kind"] == "LIBRARY_CALL"]
        interface_edges = [
            e for e in self.model["edges"]
            if e["kind"] == "EXTERNAL_CALL" and e.get("details", {}).get("method") == "pluginTransfer"
        ]
        self.assertTrue(library_edges, "using-for library calls should remain visible as separate edges")
        self.assertTrue(interface_edges, "typed interface calls should remain visible as external-call edges")
        self.assertTrue(any(e.get("implementation_resolution") == "UNRESOLVED" for e in interface_edges))

    def test_model_embeds_full_source_with_relative_path_hash_and_line_metadata(self):
        sources = {item["path"]: item for item in self.model["sources"]}
        source = sources["src/Protocol.sol"]
        expected = (self.root / "src" / "Protocol.sol").read_bytes()
        self.assertEqual(source["status"], "EMBEDDED")
        self.assertEqual(source["content"], expected.decode("utf-8-sig"))
        self.assertEqual(source["sha256"], hashlib.sha256(expected).hexdigest())
        self.assertEqual(source["line_count"], len(source["content"].splitlines()))
        self.assertNotIn(str(self.root), source["path"])
        self.assertLessEqual(self.model["source_inventory"]["embedded_bytes"], 8 * 1024 * 1024)
        self.assertRegex(self.model["workspace_key"], r"^[0-9a-f]{32}$")
        self.assertEqual(build_explorer_model(self.index, root=self.root)["workspace_key"], self.model["workspace_key"])

    def test_model_preserves_function_to_storage_and_asset_relationships(self):
        kinds = {edge["kind"] for edge in self.model["edges"]}
        self.assertTrue(kinds & {"READS", "WRITES", "MUTATES"})
        self.assertIn("ASSET_FLOW", kinds)
        self.assertTrue(any(node["kind"] == "mapping" for node in self.model["nodes"]))
        self.assertEqual(self.model["summary"]["declarations"], 3)

    def test_every_indexed_declaration_is_present_in_directory_groups(self):
        declarations = {
            node["id"] for node in self.model["nodes"] if node["type"] == "declaration"
        }
        grouped = {
            declaration_id
            for group in self.model["groups"]
            for declaration_id in group.get("declarations", [])
        }
        self.assertSetEqual(declarations, grouped)
        self.assertTrue(any(node["label"] == "Protocol" for node in self.model["nodes"]))

    def test_html_is_a_self_contained_interactive_graph(self):
        output = self.root / ".lowkey" / "link-graph.html"
        path = render_explorer_html(self.index, root=self.root, output=output)
        document = path.read_text(encoding="utf-8")
        self.assertIn('id="graph"', document)
        self.assertIn("EntryPoints", document)
        self.assertIn("Architecture", document)
        self.assertIn(">Graph</button>", document)
        self.assertIn("Function flow", document)
        self.assertIn("Storage", document)
        self.assertIn("Asset flow", document)
        self.assertIn('data-filter="interface"', document)
        self.assertIn('data-filter="library"', document)
        self.assertIn("search-results", document)
        self.assertIn("STATIC_SOURCE", document)
        self.assertIn('id="entrypoint-explorer"', document)
        self.assertIn("focus_group_ids", document)
        self.assertIn("incidentEdgesByNode", document)
        self.assertIn("function edgeGeometry(edge,index)", document)
        self.assertIn('id="source-drawer"', document)
        self.assertIn("Open full Solidity source", document)
        self.assertIn("function renderSourceWindow(source)", document)
        self.assertIn("NESTED TYPES & DECLARATIONS", document)
        self.assertIn("function renderTypeInspector(parent,selected)", document)
        self.assertIn("INHERITANCE / C3 LINEARIZATION", document)
        self.assertIn("COMPILER DISPATCH FACTS", document)
        self.assertIn("INTERFACE IMPLEMENTATION BINDING", document)
        self.assertIn("ASSERTED ASSUMPTION", document)
        self.assertIn("function manualBindingEdges(sourceEdges)", document)
        self.assertIn('data-intelligence-view="brief"', document)
        self.assertIn('data-intelligence-view="workflows"', document)
        self.assertIn('data-intelligence-view="flow"', document)
        self.assertIn('data-intelligence-view="graph"', document)
        self.assertIn("Flow Explorer", document)
        self.assertIn("function renderFlowExplorerPanel()", document)
        self.assertIn("flow-workbench-header", document)
        self.assertIn("flow-tree-pane", document)
        self.assertIn("flow-source-pane", document)
        self.assertIn("flow-arrow-connector", document)
        self.assertIn("M12 0 V27 M6 21 L12 29 L18 21", document)
        self.assertIn("function appendArrow(parent,edge,targetLabel)", document)
        self.assertIn("flow-workspace-active", document)
        self.assertIn("← Overview", document)
        self.assertIn("Open contract in graph", document)
        self.assertIn("function startFlowPanelResize", document)
        self.assertIn("function applyFlowPanelState", document)
        self.assertIn("flow-outer-resizer", document)
        self.assertIn("flow-max-inspector", document)
        self.assertIn("function relationshipShortLabel(kind)", document)
        self.assertIn("function relationshipStatusLabel(edge)", document)
        self.assertIn('DIRECT:"The target was found in code"', document)
        self.assertNotIn('"flow-status",(edge.resolution||"UNKNOWN")', document)
        self.assertIn("Line tail = FROM (source); arrowhead = TO (target)", document)
        self.assertIn("Hover or select a line to see its relationship as a plain-language verb", document)
        self.assertIn("relationshipShortLabel(e.kind)", document)
        self.assertIn('CONTAINS:relationshipDefinition("Declaration ownership","Contains declaration"', document)
        self.assertIn("edge-label-visible", document)
        self.assertIn("const revealEdgeLabel=function(event)", document)
        self.assertIn("const hideEdgeLabel=function()", document)
        self.assertIn("#graph .edge-label.edge-label-visible{display:block!important", document)
        self.assertIn("function ensureGraphArrowMarkers()", document)
        self.assertIn("function appendGraphArrowMarker(defs,id,color)", document)
        self.assertIn('const graphArrowFamilies={call:"CALLS",state:"READS",interface:"EXTERNAL_CALL",static:"INHERITS",asset:"ASSET_FLOW",runtime:"RUNTIME_CALL_OBSERVED",structure:"CONTAINS",error:"REVERTS",unknown:"UNKNOWN"};', document)
        self.assertIn('markerUnits:"strokeWidth"', document)
        self.assertIn('markerWidth:"10"', document)
        self.assertIn('markerHeight:"8"', document)
        self.assertIn('orient:"auto"', document)
        self.assertIn('path.style.markerEnd="url(#"+graphArrowMarkerId(e.kind,selectedEdge===e.id)+")"', document)
        self.assertIn('appendGraphArrowMarker(defs,"graph-arrow-selected","#FFFFFF")', document)
        self.assertNotIn("function syncGraphArrowMarkerScale()", document)
        self.assertNotIn('markerUnits:"userSpaceOnUse"', document)
        self.assertIn("function inspectorPlainDescription(selected,functions,state)", document)
        self.assertIn("Stored values this function touches", document)
        self.assertIn("Follow this code in Flow Explorer", document)
        self.assertIn("Functions in this contract", document)
        self.assertIn("Functions that read or change this value", document)
        self.assertIn("workspace-nav", document)
        self.assertIn("version:5", document)
        self.assertIn("if(saved.version<4)", document)
        self.assertIn("function renderInspectorGroup(parent,title,description,count,open)", document)
        self.assertIn('id="bookmark-explorer"', document)
        self.assertIn('id="scope-inline-libraries"', document)
        self.assertIn('id="scope-excluded-paths"', document)
        self.assertIn('id="scope-apply-paths"', document)
        self.assertIn("Exclude contract from scope", document)
        self.assertIn("function renderScopePanel()", document)
        self.assertIn("function saveWorkspaceState()", document)
        self.assertIn("function loadWorkspaceState()", document)
        self.assertIn("manual_positions", document)
        self.assertIn("Mark investigated", document)
        self.assertIn('class="activity-rail"', document)
        self.assertIn('data-rail="source"', document)
        self.assertIn('data-rail="explorer"', document)
        self.assertIn('class="workspace-footer"', document)
        self.assertIn('<div class="modal-shade" id="import-modal">', document)
        self.assertIn('id="footer-visible-nodes"', document)
        self.assertIn("grid-template-columns:58px var(--left-size) minmax(360px,1fr) var(--right-size)", document)
        self.assertIn("function activateRail(action)", document)
        self.assertIn("function renderWorkspaceFooter()", document)
        self.assertIn('data-panel-toggle="explorer"', document)
        self.assertIn('data-panel-toggle="inspector"', document)
        self.assertIn('id="toggle-focus-mode"', document)
        self.assertIn('id="toggle-inspector"', document)
        self.assertIn("function togglePanel(which)", document)
        self.assertIn("function toggleFocusMode(force)", document)
        self.assertIn("explorer_collapsed", document)
        self.assertIn("inspector_collapsed", document)
        self.assertIn("focus_mode", document)
        self.assertIn('data:image/svg+xml;base64,', document)
        self.assertNotIn('"11923":', document)
        self.assertNotIn("__FIGMA_GRAPH_ASSETS__", document)
        self.assertNotIn('id="graph-halos"', document)
        self.assertNotIn("function renderClusterHalos()", document)
        self.assertIn("nodeAssetPair(n)", document)
        self.assertIn("function layoutProjection(projection,rootId)", document)
        self.assertIn("SOURCE INVENTORY", document)
        self.assertIn('data-inventory="entrypoints"', document)
        self.assertIn('data-inventory="functions"', document)
        self.assertIn('data-inventory="storage"', document)
        self.assertIn('data-inventory="assets"', document)
        self.assertIn("functionInventoryProjection(contractId)", document)
        self.assertIn("keep_isolated_node_ids", document)
        self.assertIn('data-right-tab="details"', document)
        self.assertIn('data-right-tab="pathway"', document)
        self.assertIn('data-right-tab="source"', document)
        self.assertIn('id="right-pane-details"', document)
        self.assertIn('id="right-pane-pathway"', document)
        self.assertIn('id="right-pane-source"', document)
        self.assertIn("function setRightTab(tab)", document)
        self.assertIn("right_tab:rightTab", document)
        self.assertIn('id="graph-legend"', document)
        self.assertIn("NODES</h4>", document)
        self.assertIn("CONNECTIONS</h4>", document)
        self.assertIn('id="graph-key-toggle"', document)
        self.assertIn('id="graph-key-close"', document)
        self.assertIn('id="graph-legend" role="region"', document)
        self.assertIn('aria-expanded="false" aria-controls="graph-legend"', document)
        self.assertLess(document.index('</div>\n      <div class="graph-legend" id="graph-legend"'), document.index('<section class="protocol-intelligence-panel"'))
        self.assertNotIn('class="graph-legend" id="graph-legend"', document[document.index('<div class="graph-stage"'):document.index('</div>\n      <div class="graph-legend"')])
        self.assertIn("Contract / interface / library", document)
        self.assertIn("Reads / writes storage", document)
        self.assertIn("Seen in runtime trace", document)
        self.assertIn(".graph-key-line:after", document)
        self.assertIn('NODE_FAMILY_COLORS={contract:"#009E73",function:"#0072B2",code:"#B899FC",state:"#CC79A7",asset:"#E69F00",external:"#F56E6E"}', document)
        self.assertIn(".node-key-mark.contract,.node-key-mark.function,.node-key-mark.code,.node-key-mark.state,.node-key-mark.asset,.node-key-mark.external{", document)
        self.assertIn(".node-key-mark.asset{border-radius:0!important;transform:rotate(45deg) scale(.84)!important}", document)
        self.assertIn("#graph-legend.graph-legend[hidden]{display:none!important}", document)
        self.assertIn("function setGraphKeyOpen(open)", document)
        self.assertIn('class:"edge-hit-area"', document)
        self.assertIn('"vector-effect":"non-scaling-stroke"', document)
        self.assertIn("function relationshipFamily(kind)", document)
        self.assertIn("function relationshipColor(kind)", document)
        self.assertIn("const RELATIONSHIP_FAMILY_STYLES={", document)
        self.assertIn("function relationshipVisual(kind)", document)
        self.assertIn("function syncGraphLegendPalette()", document)
        self.assertIn('data-node-family="contract"', document)
        self.assertIn('data-relationship-family="structure"', document)
        self.assertIn('class="legend-line structure" data-relationship-family="structure"', document)
        self.assertIn(".path-legend [data-relationship-family]:after", document)
        self.assertIn('line.setAttribute("stroke",relationshipColor(edge.kind))', document)
        self.assertIn('path.style.stroke=relationshipColor(e.kind)', document)
        self.assertIn('path.style.strokeDasharray=relationshipVisual(e.kind).dashArray', document)
        self.assertIn('graph-key-open', document)
        self.assertIn('@container graph-center (max-width:760px)', document)
        self.assertIn('@container graph-center (max-width:440px)', document)
        self.assertIn('@container graph-center (max-width:840px)', document)
        self.assertIn('grid-template-columns:minmax(0,1fr)!important;grid-template-rows:auto auto auto minmax(0,1fr)!important', document)
        self.assertIn('stroke:"#0E141B","stroke-width":"0.48"', document)
        self.assertIn('graphArrowMarkerId(e.kind,selectedEdge===e.id)', document)
        self.assertIn('appendGraphArrowMarker(defs,"graph-arrow-"+entry[0],relationshipColor(entry[1]))', document)
        self.assertIn('path.style.markerEnd=', document)
        self.assertIn('#graph .edge.path-selected{marker-end:url(#graph-arrow-selected)!important}', document)
        self.assertNotIn('syncGraphArrowMarkerScale();', document)
        self.assertNotIn('marker.setAttribute("markerWidth"', document)
        self.assertIn('function observeGraphStageSize()', document)
        self.assertIn('new ResizeObserver(function()', document)
        self.assertIn('.edge.relation-dimmed{stroke-opacity:.20!important}', document)
        self.assertIn('.edge.dimmed{stroke-opacity:.20}', document)
        self.assertIn('.edge{fill:none;stroke:#607f9f;stroke-width:2;opacity:1;stroke-opacity:.76', document)
        self.assertIn('path.setAttribute("d",d)', document)
        self.assertNotIn("function edgeArrowPath(", document)
        self.assertNotIn('class:"edge-arrow', document)
        self.assertNotIn("edgeArrowElementsById", document)
        self.assertIn(".graph-key-section.connections{padding-left:13px!important", document)
        self.assertIn('REVERTS:relationshipDefinition("Revert condition"', document)
        self.assertIn('class="graph-key-line error"', document)
        self.assertIn("function relationshipDescription(kind)", document)
        self.assertIn("function navigationSnapshot()", document)
        self.assertIn("function syncNavigationHistory()", document)
        self.assertIn("function pushNavigationHistory()", document)
        self.assertIn("history.push(snapshot)", document)
        self.assertNotIn("if(!selectedId&&!selectedEdge)return;", document)
        self.assertIn("function goBack()", document)
        self.assertIn("no visible path in this view", document)
        self.assertIn("edgeHitElementsById", document)
        self.assertNotIn("placeColumn(", document)
        self.assertIn('group.setAttribute("role","button")', document)
        self.assertIn('class:"node-hit-area"', document)
        self.assertIn("Math.hypot(dx,dy)<5", document)
        self.assertIn("if(!moved)openNode(n.id,true)", document)
        self.assertIn("#graph .graph-node{cursor:pointer!important}", document)
        self.assertIn("clear-path-selection", document)
        self.assertIn("function zoomAt(clientX,clientY,factor)", document)
        self.assertIn("document.documentElement.requestFullscreen()", document)
        self.assertIn("body.graph-fullscreen .app", document)
        self.assertIn('id="layout-mode"', document)
        self.assertIn('value="force">Force layout</option>', document)
        self.assertIn('value="radial">Radial</option>', document)
        self.assertIn('value="hierarchical">Hierarchical</option>', document)
        self.assertIn('value="circular">Circular</option>', document)
        self.assertIn('value="grid">Grid</option>', document)
        self.assertIn('function relationshipColor(kind)', document)
        self.assertIn("function nodeBoundaryOffset(nodeId,dx,dy)", document)
        self.assertIn("function edgeGeometry(edge,index)", document)
        self.assertIn("function edgeCurvePath(geometry)", document)
        self.assertIn("const halfWidth=size.w/2,top=-size.outer/2-4,bottom=size.h+4-size.outer/2", document)
        self.assertIn("nodeBoundaryOffset(edge.source,startTangent.x,startTangent.y)", document)
        self.assertIn("nodeBoundaryOffset(edge.target,-endTangent.x,-endTangent.y)", document)
        self.assertIn("const handleLength=bend", document)
        self.assertIn("control1:{x:start.x+startTangent.x/startLength*handleLength", document)
        self.assertIn("control2:{x:end.x-endTangent.x/endLength*handleLength", document)
        self.assertIn("function ensureGraphArrowMarkers()", document)
        self.assertIn("function appendGraphArrowMarker(defs,id,color)", document)
        self.assertIn('const graphArrowFamilies={call:"CALLS",state:"READS",interface:"EXTERNAL_CALL",static:"INHERITS",asset:"ASSET_FLOW",runtime:"RUNTIME_CALL_OBSERVED",structure:"CONTAINS",error:"REVERTS",unknown:"UNKNOWN"};', document)
        self.assertIn('markerUnits:"strokeWidth"', document)
        self.assertIn('markerWidth:"10"', document)
        self.assertIn('markerHeight:"8"', document)
        self.assertIn('orient:"auto"', document)
        self.assertIn('path.style.markerEnd="url(#"+graphArrowMarkerId(e.kind,selectedEdge===e.id)+")"', document)
        self.assertIn('appendGraphArrowMarker(defs,"graph-arrow-selected","#FFFFFF")', document)
        self.assertNotIn("function syncGraphArrowMarkerScale()", document)
        self.assertNotIn('markerUnits:"userSpaceOnUse"', document)
        self.assertIn('layoutMode==="hierarchical"', document)
        self.assertIn('layoutMode==="circular"', document)
        self.assertIn('layoutMode==="grid"', document)
        self.assertIn('data-inventory', document)
        self.assertIn('function syncPanelControls()', document)
        self.assertIn("Select a link to highlight it on the map", document)
        self.assertIn('el("circle",{cx:size.w/2,cy:22,r:20,class:"node-body"})', document)
        self.assertIn("const dx=b.x-a.x,dy=b.y-a.y,length=Math.hypot(dx,dy)||1,radius=21", document)
        self.assertNotIn("__GRAPH_DATA__", document)
        self.assertNotIn("__SERVER_MODE__", document)
        self.assertNotIn('<script src="https://', document)

    def test_clipped_graph_edges_keep_forward_marker_tangents_after_repositioning(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("Node.js is unavailable for the SVG geometry regression test")

        document = render_explorer_document(self.model)
        start = document.index("function nodeBoundaryOffset")
        end = document.index("const graphArrowFamilies", start)
        geometry_functions = document[start:end]
        script = r"""
const nodeRecords = new Map([
  ["source", {id:"source", w:220, h:94, outer:56}],
  ["target", {id:"target", w:200, h:78, outer:40}]
]);
const positions = new Map();
function node(id) { return nodeRecords.get(id); }
function dimensions(item) { return {w:item.w, h:item.h, outer:item.outer}; }
""" + geometry_functions + r"""
const cases = [
  [{x:0,y:0}, {x:230,y:0}, 0],
  [{x:0,y:0}, {x:0,y:230}, 1],
  [{x:0,y:0}, {x:210,y:40}, 2],
  [{x:330,y:120}, {x:500,y:370}, 3],
  [{x:500,y:420}, {x:300,y:100}, 4],
  [{x:0,y:0}, {x:720,y:190}, 5]
];
for (const [a,b,index] of cases) {
  positions.set("source", a);
  positions.set("target", b);
  const geometry = edgeGeometry({source:"source", target:"target"}, index);
  const forward = {x:b.x-a.x, y:b.y-a.y};
  const startTangent = {
    x:geometry.control1.x-geometry.start.x,
    y:geometry.control1.y-geometry.start.y
  };
  const endTangent = {
    x:geometry.end.x-geometry.control2.x,
    y:geometry.end.y-geometry.control2.y
  };
  const startDot = startTangent.x*forward.x + startTangent.y*forward.y;
  const endDot = endTangent.x*forward.x + endTangent.y*forward.y;
  const values = [geometry.start.x, geometry.start.y, geometry.end.x,
    geometry.end.y, geometry.control1.x, geometry.control1.y,
    geometry.control2.x, geometry.control2.y];
  if (!values.every(Number.isFinite) || startDot <= 0 || endDot <= 0) {
    throw new Error("Invalid/reversed curve tangent for case " + index +
      ": startDot=" + startDot + ", endDot=" + endDot);
  }
}
console.log("PASS: six short, vertical, diagonal and long repositioned edges keep forward endpoint tangents");
"""
        completed = subprocess.run(
            [node, "-e", script], capture_output=True, text=True, check=False
        )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("six", completed.stdout)

    def test_folder_projection_is_contract_level_and_preserves_all_underlying_edges(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("Node.js is unavailable for the projection regression test")
        document = render_explorer_document(self.model)
        helper_start = document.index("function relationshipEntityLabel(item){")
        start = document.index("function folderProjection(folder){", helper_start)
        end = document.index("function selectedContractProjection(contractId){", start)
        projection = document[helper_start:end]
        script = r"""
const MODEL = {
  groups: [{id:"group:src", folder:"src", declarations:["A","B","Solo"]}],
  nodes: [
    {id:"A", type:"declaration", label:"Vault", declaration_kind:"contract", folder:"src"},
    {id:"B", type:"declaration", label:"Strategy", declaration_kind:"contract", folder:"src"},
    {id:"Solo", type:"declaration", label:"Isolated", declaration_kind:"contract", folder:"src"},
    {id:"a.deposit", type:"function", label:"deposit()", contract_id:"A", entrypoint:true, visibility:"external"},
    {id:"a.withdraw", type:"function", label:"withdraw()", contract_id:"A"},
    {id:"b.execute", type:"function", label:"execute()", contract_id:"B"},
    {id:"b.state", type:"state", label:"shares", contract_id:"B"},
    {id:"ext.oracle", type:"external", label:"PriceOracle", resolution:"UNRESOLVED"},
    {id:"branch.condition", type:"external", label:"synthetic branch condition", resolution:"DIRECT"}
  ],
  edges: [
    {id:"edge-1", source:"a.deposit", target:"b.execute", kind:"CALLS", evidence:"COMPILER_AST", resolution:"DIRECT", file:"src/Vault.sol", line:10},
    {id:"edge-2", source:"a.withdraw", target:"b.execute", kind:"CALLS", evidence:"COMPILER_AST", resolution:"DIRECT", file:"src/Vault.sol", line:20},
    {id:"edge-3", source:"a.deposit", target:"b.execute", kind:"CALLS", evidence:"COMPILER_AST", resolution:"AMBIGUOUS", file:"src/Vault.sol", line:30},
    {id:"edge-4", source:"a.deposit", target:"ext.oracle", kind:"EXTERNAL_CALL", evidence:"STATIC_SOURCE", resolution:"UNRESOLVED", file:"src/Vault.sol", line:40},
    {id:"edge-5", source:"b.execute", target:"b.state", kind:"READS", evidence:"COMPILER_AST", resolution:"DIRECT", file:"src/Strategy.sol", line:50},
    {id:"edge-6", source:"a.deposit", target:"ext.oracle", kind:"ASSET_FLOW", evidence:"STATIC_SOURCE", resolution:"DIRECT", direction:"IN", asset:"USDC", file:"src/Vault.sol", line:60},
    {id:"edge-7", source:"a.withdraw", target:"ext.oracle", kind:"ASSET_FLOW", evidence:"STATIC_SOURCE", resolution:"DIRECT", direction:"OUT", asset:"USDC", file:"src/Vault.sol", line:70},
    {id:"edge-8", source:"a.deposit", target:"branch.condition", kind:"BRANCH_CONDITION", evidence:"LEXICAL_SOURCE", resolution:"DIRECT", file:"src/Vault.sol", line:80}
  ],
  review_leads: []
};
const byId = new Map(MODEL.nodes.map(item => [item.id, item]));
function node(id) { return byId.get(id); }
function visibleNode(item) { return !!item; }
function visibleEdge() { return true; }
function isEntryPoint(item) { return item.entrypoint === true || item.visibility === "external" || item.visibility === "public"; }
function relationshipShortLabel(kind) { return kind; }
""" + projection + r"""
const result = folderProjection("src");
const names = result.nodes.map(item => item.id).sort();
const expectedNodes = ["A", "B", "Solo", "ext.oracle"].sort();
if (JSON.stringify(names) !== JSON.stringify(expectedNodes)) {
  throw new Error("Unexpected architecture nodes: " + JSON.stringify(names));
}
if (result.nodes.some(item => ["function", "state"].includes(item.type))) {
  throw new Error("Folder overview leaked function or storage declarations");
}
const groupedCalls = result.edges.find(edge => edge.kind === "CALLS" && edge.resolution === "DIRECT");
if (!groupedCalls || groupedCalls.count !== 2 ||
    JSON.stringify(groupedCalls.edge_ids.slice().sort()) !== JSON.stringify(["edge-1","edge-2"])) {
  throw new Error("CALLS aggregate count or exact edge IDs were not preserved");
}
if (!result.edges.some(edge => edge.kind === "CALLS" && edge.resolution === "AMBIGUOUS" && edge.count === 1)) {
  throw new Error("Different resolution states were incorrectly merged");
}
if (!result.edges.some(edge => edge.kind === "EXTERNAL_CALL" && edge.evidence === "STATIC_SOURCE" && edge.resolution === "UNRESOLVED")) {
  throw new Error("External unresolved relationship was not preserved");
}
if (result.edges.filter(edge => edge.kind === "ASSET_FLOW").length !== 2) {
  throw new Error("Opposite asset movement directions were incorrectly merged");
}
if (result.edges.some(edge => edge.kind === "BRANCH_CONDITION") ||
    result.nodes.some(item => item.id === "branch.condition")) {
  throw new Error("Function-level branch condition leaked into the contract architecture view");
}
if (!result.keep_isolated_node_ids.includes("Solo")) {
  throw new Error("Isolated contracts are not retained for discovery");
}
const ids = result.edges.flatMap(edge => edge.edge_ids).sort();
if (JSON.stringify(ids) !== JSON.stringify(["edge-1","edge-2","edge-3","edge-4","edge-6","edge-7"].sort())) {
  throw new Error("Underlying edge IDs were lost: " + JSON.stringify(ids));
}
console.log("PASS: contract-level folder projection preserves edge IDs, evidence, resolution, asset direction and isolated contracts");
"""
        completed = subprocess.run(
            [node, "-e", script], capture_output=True, text=True, check=False
        )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("contract-level folder projection", completed.stdout)

    def test_relationship_catalogue_covers_emitted_and_required_relationship_kinds(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("Node.js is unavailable for relationship semantics regression test")
        document = render_explorer_document(self.model)
        start = document.index("function relationshipDefinition(")
        end = document.index("const NODE_FAMILY_COLORS=", start)
        catalogue = document[start:end]
        explain_start = document.index("function relationshipBeginnerExplanation(edge){")
        explain_end = document.index("function relationshipTooltipScreenAnchor(edge){", explain_start)
        explanation = document[explain_start:explain_end]
        asset_start = document.index("const ASSET_OPERATION_DEFINITIONS={")
        asset_end = document.index("function relationshipBeginnerExplanation(edge){", asset_start)
        asset_semantics = document[asset_start:asset_end]
        kinds = sorted({edge["kind"] for edge in self.model["edges"]} | {
            "CALLS","LIBRARY_CALL","USES_LIBRARY","EXTERNAL_CALL","INTERFACE_CALL",
            "ASSERTED_BINDING","APPLIES_MODIFIER","VIRTUAL_DISPATCH_CANDIDATE","OVERRIDES",
            "READS","READS_CONSTANT","READS_IMMUTABLE","TRANSIENT_READS","WRITES",
            "MUTATES","DELETES","TRANSIENT_WRITES","TRANSIENT_DELETES","INITIALIZES",
            "ALIASES_STORAGE","UNRESOLVED_STORAGE","UNRESOLVED_MUTATION","ASSET_FLOW",
            "INHERITS","USES_TYPE","EMITS","REVERTS","IMPORTS","CONTAINS","DECLARES",
            "RUNTIME_CALL_OBSERVED","BRANCH_CONDITION","UNRESOLVED_CALL"
        })
        script = catalogue + asset_semantics + explanation + r"""
function node(id){return id==="USDC"?{label:"USDC"}:null;}
const kinds = """ + json.dumps(kinds) + r""";
for (const kind of kinds) {
  const definition = RELATIONSHIP_DEFINITIONS[kind];
  if (!definition || !definition.family || !definition.label || !definition.meaning ||
      !definition.sourceRole || !definition.targetRole || !definition.why || !definition.limitation) {
    throw new Error("Missing relationship semantics for " + kind);
  }
  const explanation = relationshipBeginnerExplanation({
    kind, evidence:"STATIC_SOURCE", resolution:"DIRECT",
    source:"source", target:"target"
  });
  if (!explanation.meaning || !explanation.sourceRole || !explanation.targetRole) {
    throw new Error("Incomplete beginner explanation for " + kind);
  }
}
const asset = relationshipBeginnerExplanation({
  kind:"ASSET_FLOW", evidence:"YUL_CALL_DECODE", resolution:"INFERRED",
  source:"approve()", target:"USDC", direction:"allowance",
  status:"APPROVAL_ATTEMPT", operation_kind:"TOKEN_APPROVAL",
  spender:"router", amount:"amount", native_value:"0"
});
if (!asset.meaning.includes("spend amount USDC") ||
    !asset.meaning.includes("It does not send tokens")) {
  throw new Error("Approval was not explained as allowance permission");
}
const unknown = relationshipBeginnerExplanation({
  kind:"FUTURE_UNKNOWN_KIND", evidence:"STATIC_SOURCE", resolution:"UNRESOLVED"
});
if (!unknown.meaning.includes("cannot explain it yet")) {
  throw new Error("Unknown relationship kind was described as a known generic edge");
}
console.log("PASS: " + kinds.length + " relationship kinds have explicit direction, evidence and limitations");
"""
        completed = subprocess.run(
            [node, "-e", script], capture_output=True, text=True, check=False
        )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("relationship kinds have explicit", completed.stdout)

    def test_shared_relationship_tooltip_supports_large_graphs_keyboard_and_drag_updates(self):
        document = render_explorer_document(self.model)
        self.assertIn('id="relationship-tooltip"', document)
        self.assertIn('role="tooltip" aria-live="polite"', document)
        self.assertIn('hitPath.addEventListener("pointerenter",revealEdgeLabel)', document)
        self.assertIn('hitPath.addEventListener("focus",function(){revealEdgeLabel(null)})', document)
        self.assertIn('hitPath.addEventListener("blur",hideEdgeLabel)', document)
        self.assertIn("showSharedRelationshipTooltip(e,event&&event.clientX,event&&event.clientY,false)", document)
        self.assertIn("pinnedRelationshipTooltipId=edge.id", document)
        self.assertIn("function refreshSharedRelationshipTooltip()", document)
        self.assertIn("refreshSharedRelationshipTooltip();", document)
        position_start = document.index("function renderPositionsOnly(changedNodeId){")
        position_end = document.index("let minimapBounds=null;", position_start)
        position_update = document[position_start:position_end]
        self.assertIn("bezierMidpoint(geometry)", position_update)
        self.assertIn('label.setAttribute("x",midpoint.x)', position_update)
        self.assertIn("refreshSharedRelationshipTooltip()", position_update)
        self.assertIn("showSharedRelationshipTooltip(selectedRelationship,null,null,true)", document)

    def test_pathway_hover_text_is_plain_and_shows_asset_from_to(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("Node.js is unavailable for pathway hover wording regression test")
        document = render_explorer_document(self.model)
        helper_start = document.index("function relationshipEntityLabel(item){")
        helper_end = document.index("function folderProjection(folder){", helper_start)
        helpers = document[helper_start:helper_end]
        asset_start = document.index("const ASSET_OPERATION_DEFINITIONS={")
        asset_end = document.index("function relationshipBeginnerExplanation(edge){", asset_start)
        asset_semantics = document[asset_start:asset_end]
        helpers += asset_semantics
        start = document.index("function relationshipHoverVerb(kind,edge){")
        end = document.index("function showSharedRelationshipTooltip(edge,clientX,clientY,pinned){", start)
        helpers += document[start:end]
        script = helpers + r"""
const nodes = {
  vault:{id:"vault",label:"Vault"},
  withdraw:{id:"withdraw",label:"withdraw()",contract_id:"vault"},
  total:{id:"total",label:"totalSupply"},
  usdc:{id:"usdc",label:"USDC"}
};
function node(id){return nodes[id]||null;}
const contains=relationshipHoverRoute({kind:"CONTAINS",source:"vault",target:"withdraw"});
if(contains!=="Vault contains withdraw()")throw new Error(contains);
const reads=relationshipHoverRoute({kind:"READS",source:"withdraw",target:"total"});
if(reads!=="withdraw() reads totalSupply")throw new Error(reads);
const outgoing=relationshipHoverRoute({kind:"ASSET_FLOW",source:"withdraw",target:"usdc",direction:"OUT",status:"TRANSFER_ATTEMPT",sender:"address(this)",recipient:"recipient",amount:"amount"});
if(outgoing!=="withdraw() transfers USDC from Vault to recipient · amount")throw new Error(outgoing);
const incoming=relationshipHoverRoute({kind:"ASSET_FLOW",source:"withdraw",target:"usdc",direction:"IN",status:"TRANSFER_ATTEMPT",sender:"from",recipient:"address(this)"});
if(incoming!=="withdraw() receives USDC from from")throw new Error(incoming);
const unresolved=relationshipHoverRoute({kind:"ASSET_FLOW",source:"withdraw",target:"usdc",direction:"UNRESOLVED",status:"TRANSFER_ATTEMPT",operation_kind:"TOKEN_TRANSFER",sender:"alice",recipient:"bob",amount:"amount"});
if(unresolved!=="withdraw() transfers USDC from alice to bob · amount")throw new Error(unresolved);
console.log("PASS: pathway hover says what contains what and shows asset source, destination and amount");
"""
        completed = subprocess.run(
            [node, "-e", script], capture_output=True, text=True, check=False
        )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("shows asset source, destination and amount", completed.stdout)
        tooltip_start = document.index("function showSharedRelationshipTooltip(edge,clientX,clientY,pinned){")
        tooltip_end = document.index("function hideSharedRelationshipTooltip(edgeId){", tooltip_start)
        tooltip = document[tooltip_start:tooltip_end]
        self.assertNotIn("tooltip-meta", tooltip)
        self.assertNotIn("relationshipEvidenceMeaning", tooltip)
        self.assertNotIn("relationshipResolutionMeaning", tooltip)

    def test_focused_function_projection_never_adds_directory_nodes_to_pathways(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("Node.js is unavailable for focused projection regression test")
        document = render_explorer_document(self.model)
        start = document.index("function functionProjection(contractId,focusFunction,focusedOnly){")
        end = document.index("function functionInventoryProjection(contractId){", start)
        projection = document[start:end]
        script = r"""
const items = [
  {id:"vault",type:"declaration",label:"Vault",folder:"src",declaration_kind:"contract"},
  {id:"router",type:"declaration",label:"Router",folder:"src/interfaces",declaration_kind:"contract"},
  {id:"entry",type:"function",label:"Vault.deposit()",contract_id:"vault",visibility:"external"},
  {id:"helper",type:"function",label:"Router.execute()",contract_id:"router",visibility:"internal"},
  {id:"group:src",type:"group",label:"src",folder:"src"},
  {id:"group:src/interfaces",type:"group",label:"src/interfaces",folder:"src/interfaces"}
];
const byId=new Map(items.map(item=>[item.id,item]));
function node(id){return byId.get(id)||null;}
function visibleNode(item){return !!item;}
function visibleEdge(){return true;}
function isEntryPoint(item){return item.visibility==="external";}
const scopePreferences={inline_libraries:true};
const MODEL={nodes:items,edges:[
  {id:"call",source:"entry",target:"helper",kind:"CALLS"},
  {id:"own-entry",source:"vault",target:"entry",kind:"CONTAINS"},
  {id:"own-helper",source:"router",target:"helper",kind:"CONTAINS"}
]};
function overviewProjection(){return {nodes:[node("vault"),node("router")],edges:[
  {id:"overview-call",source:"vault",target:"router",kind:"CALLS"}
]};}
""" + projection + r"""
for(const focusedOnly of [true,false]){
  const result=functionProjection("vault","entry",focusedOnly);
  if(result.nodes.some(item=>item.type==="group"||String(item.label).includes("/")))
    throw new Error("Focused pathway contains a directory node: "+JSON.stringify(result.nodes.filter(item=>item.type==="group"||String(item.label).includes("/"))));
  if(result.edges.some(edge=>String(edge.source).startsWith("group:")||String(edge.target).startsWith("group:")))
    throw new Error("Focused pathway connects through a source folder");
  if(!result.nodes.some(item=>item.id==="entry")||!result.nodes.some(item=>item.id==="helper"))
    throw new Error("Removing directory nodes also removed real function relationships");
}
console.log("PASS: focused and wider function projections keep contract/function links without directory nodes");
"""
        completed = subprocess.run([node, "-e", script], capture_output=True, text=True, check=False)
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("without directory nodes", completed.stdout)
        self.assertNotIn('const groupId="group:"+owner.folder', document)
        self.assertNotIn("Focused contract belongs to this source folder group.", document)
        self.assertNotIn("Project folder ownership.", document)

    def test_overview_aggregate_hover_names_the_real_entities_not_the_folder_groups(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("Node.js is unavailable for grouped relationship regression test")
        document = render_explorer_document(self.model)
        helper_start = document.index("function relationshipEntityLabel(item){")
        helper_end = document.index("function folderProjection(folder){", helper_start)
        helpers = document[helper_start:helper_end]
        route_start = document.index("function relationshipHoverRoute(edge){")
        route_end = document.index("function showSharedRelationshipTooltip(edge,clientX,clientY,pinned){", route_start)
        route = document[route_start:route_end]
        overview_start = document.index("function overviewProjection(){")
        overview_end = document.index("function currentProjection(){", overview_start)
        overview = document[overview_start:overview_end]
        details_start = document.index("function showEdgeDetails(e,push){")
        details_end = document.index("function ", details_start + 10)
        details = document[details_start:details_end]
        script = helpers + route + r"""
const nodes = {
  "f1":{id:"f1",type:"function",contract:"Vault",name:"deposit",label:"Vault.deposit(uint256)"},
  "f2":{id:"f2",type:"function",contract:"Vault",name:"withdraw",label:"Vault.withdraw(uint256)"},
  "f3":{id:"f3",type:"function",contract:"Vault",name:"claim",label:"Vault.claim()"},
  "ev1":{id:"ev1",type:"event",contract:"IVaultEvents",name:"Deposited",label:"IVaultEvents.Deposited"},
  "ev2":{id:"ev2",type:"event",contract:"IVaultEvents",name:"Withdrawn",label:"IVaultEvents.Withdrawn"},
  "g1":{id:"group:src",type:"group",label:"src"},
  "g2":{id:"group:src/interfaces",type:"group",label:"src/interfaces"}
};
function node(id){return nodes[id]||null;}
const row={aggregate:true,kind:"EMITS",source:"group:src",target:"group:src/interfaces",count:3};
recordAggregateEntity(row,"source",nodes.f1);
recordAggregateEntity(row,"source",nodes.f2);
recordAggregateEntity(row,"source",nodes.f3);
recordAggregateEntity(row,"target",nodes.ev1);
recordAggregateEntity(row,"target",nodes.ev2);
finishAggregateEntities(row);
const summary=relationshipHoverRoute(row);
if(summary!=="3 functions emit 2 events")throw new Error("Misleading overview summary: "+summary);
const one={aggregate:true,kind:"EMITS",source:"group:src",target:"group:src/interfaces",count:1};
recordAggregateEntity(one,"source",nodes.f1);
recordAggregateEntity(one,"target",nodes.ev1);
finishAggregateEntities(one);
const exact=relationshipHoverRoute(one);
if(exact!=="Vault.deposit() emits Deposited")throw new Error("Single relationship lost its true participants: "+exact);
console.log("PASS: grouped event edge names actual functions and events, not folder groups");
"""
        completed = subprocess.run([node, "-e", script], capture_output=True, text=True, check=False)
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn('recordAggregateEntity(row,"source",a)', overview)
        self.assertIn('recordAggregateEntity(row,"target",b)', overview)
        self.assertIn("source_name:relationshipEntityLabel(a)", overview)
        self.assertIn("target_name:relationshipEntityLabel(b)", overview)
        self.assertIn("if(e.aggregate!==true)", details)
        self.assertIn("relationshipAggregateSummary(e)", details)
        self.assertIn("relationshipHoverRoute(item)", document)

    def test_overview_projection_uses_real_path_endpoints_not_directory_groups(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("Node.js is unavailable for overview projection regression test")
        document = render_explorer_document(self.model)
        helper_start = document.index("function relationshipEntityLabel(item){")
        helper_end = document.index("function folderProjection(folder){", helper_start)
        helpers = document[helper_start:helper_end]
        overview_start = document.index("function overviewProjection(){")
        overview_end = document.index("function currentProjection(){", overview_start)
        overview = document[overview_start:overview_end]
        script = helpers + overview + r"""
const nodes = {
  vault:{id:"vault",type:"declaration",kind:"contract",name:"Vault",label:"Vault",contract:"Vault",contract_id:"vault",folder:"src"},
  router:{id:"router",type:"declaration",kind:"contract",name:"Router",label:"Router",contract:"Router",contract_id:"router",folder:"src/interfaces"},
  deposit:{id:"deposit",type:"function",name:"deposit",label:"Vault.deposit()",contract:"Vault",contract_id:"vault"},
  execute:{id:"execute",type:"function",name:"execute",label:"Router.execute()",contract:"Router",contract_id:"router"},
  deposited:{id:"deposited",type:"event",name:"Deposited",label:"Deposited",contract:"IVaultEvents",contract_id:"events"},
  events:{id:"events",type:"declaration",kind:"contract",name:"IVaultEvents",label:"IVaultEvents",contract:"IVaultEvents",contract_id:"events",folder:"src/interfaces"},
  fileA:{id:"fileA",type:"file",name:"Vault.sol",label:"Vault.sol",qualified_name:"src/Vault.sol",file:"src/Vault.sol"},
  fileB:{id:"fileB",type:"file",name:"IVaultEvents.sol",label:"IVaultEvents.sol",qualified_name:"src/interfaces/IVaultEvents.sol",file:"src/interfaces/IVaultEvents.sol"}
};
const byId = new Map(Object.values(nodes).map(item=>[item.id,item]));
function node(id){return byId.get(id)||null;}
function visibleNode(item){return !!item;}
function visibleEdge(){return true;}
function relationshipShortLabel(kind){return kind;}
const MODEL={edges:[
  {id:"emit-1",source:"deposit",target:"deposited",kind:"EMITS",evidence:"LEXICAL_SOURCE",resolution:"DIRECT",file:"src/Vault.sol",line:10},
  {id:"call-1",source:"deposit",target:"execute",kind:"CALLS",evidence:"LEXICAL_SOURCE",resolution:"DIRECT",file:"src/Vault.sol",line:11},
  {id:"import-1",source:"fileA",target:"fileB",kind:"IMPORTS",evidence:"PROJECT_IMPORT_RESOLVER",resolution:"DIRECT",file:"src/Vault.sol",line:2}
]};
const result=overviewProjection();
const has=(kind,source,target)=>result.edges.some(e=>e.kind===kind&&e.source===source&&e.target===target);
if(!has("EMITS","deposit","deposited"))throw new Error("EMITS path lost its actual function/event endpoints");
if(!has("CALLS","vault","router"))throw new Error("Inter-contract call should connect contracts, not folders");
if(!has("IMPORTS","fileA","fileB"))throw new Error("IMPORTS path lost its actual file endpoints");
if(result.edges.some(e=>String(e.source).startsWith("group:")||String(e.target).startsWith("group:")))throw new Error("Directory group leaked into overview pathway endpoints");
if(result.nodes.some(n=>["src","src/interfaces"].includes(n.label)))throw new Error("Directory name rendered as a graph node");
console.log("PASS: overview paths use function/event entities, contract dependencies and file imports; no directory endpoints");
"""
        completed = subprocess.run([node, "-e", script], capture_output=True, text=True, check=False)
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("PASS: overview paths use function/event entities", completed.stdout)
        file_nodes = [item for item in self.model["nodes"] if item["type"] == "file"]
        self.assertTrue(file_nodes, "The test model should include source-file nodes")
        self.assertTrue(all("/" not in item["label"] for item in file_nodes), "File node labels must not expose directory paths")
        overview_edges = self.model.get("overview_edges") or []
        self.assertTrue(overview_edges, "The test project should produce overview connections")
        self.assertFalse(
            any(str(edge.get("source", "")).startswith("group:") or str(edge.get("target", "")).startswith("group:") for edge in overview_edges),
            "Backend overview connections must not use directory groups as endpoints",
        )
        model_ids = {item["id"] for item in self.model["nodes"]}
        self.assertTrue(all(edge["source"] in model_ids and edge["target"] in model_ids for edge in overview_edges))

    def test_token_approval_hover_describes_allowance_not_token_movement(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("Node.js is unavailable for token approval hover regression test")
        document = render_explorer_document(self.model)
        helper_start = document.index("function relationshipEntityLabel(item){")
        helper_end = document.index("function folderProjection(folder){", helper_start)
        helpers = document[helper_start:helper_end]
        asset_start = document.index("const ASSET_OPERATION_DEFINITIONS={")
        asset_end = document.index("function relationshipBeginnerExplanation(edge){", asset_start)
        asset_semantics = document[asset_start:asset_end]
        helpers += asset_semantics
        route_start = document.index("function relationshipHoverVerb(kind,edge){")
        route_end = document.index("function showSharedRelationshipTooltip(edge,clientX,clientY,pinned){", route_start)
        route = document[route_start:route_end]
        script = helpers + route + r"""
const nodes={
  fn:{id:"fn",type:"function",contract:"SafeERC20",name:"_safeApprove",label:"SafeERC20._safeApprove(IERC20,address,uint256)"},
  token:{id:"token",type:"asset",label:"USDC"}
};
function node(id){return nodes[id]||null;}
const edge={kind:"ASSET_FLOW",source:"fn",target:"token",status:"APPROVAL_ATTEMPT",
  operation_kind:"TOKEN_APPROVAL",direction:"allowance",spender:"router",amount:"100",method:"approve"};
const text=relationshipHoverRoute(edge);
if(text!=="SafeERC20._safeApprove() allows router to spend 100 USDC")throw new Error(text);
if(relationshipHoverVerb(edge.kind,edge)!=="Token approval")throw new Error("Approval is not labelled as approval");
console.log("PASS: approval relationship describes allowance, not asset transfer");
"""
        completed = subprocess.run([node, "-e", script], capture_output=True, text=True, check=False)
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("approval relationship describes allowance", completed.stdout)

    def test_initial_and_dragged_relationship_labels_share_the_cubic_midpoint(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("Node.js is unavailable for the Bezier midpoint regression test")
        document = render_explorer_document(self.model)
        start = document.index("function bezierMidpoint(geometry){")
        end = document.index("function edgeCurvePath(geometry){", start)
        midpoint_function = document[start:end]
        render_start = document.index("function renderGraph(){")
        render_end = document.index("function renderPositionsOnly(changedNodeId){", render_start)
        graph_render = document[render_start:render_end]
        position_start = document.index("function renderPositionsOnly(changedNodeId){")
        position_end = document.index("let minimapBounds=null;", position_start)
        position_render = document[position_start:position_end]
        self.assertIn("bezierMidpoint(geometry)", graph_render)
        self.assertIn("bezierMidpoint(geometry)", position_render)
        script = midpoint_function + r"""
const g = {
  start:{x:10,y:20}, control1:{x:30,y:70},
  control2:{x:90,y:40}, end:{x:110,y:100}
};
const mid = bezierMidpoint(g);
const expected = {x:10*.125+30*.375+90*.375+110*.125,
                  y:20*.125+70*.375+40*.375+100*.125};
if (Math.abs(mid.x-expected.x)>1e-9 || Math.abs(mid.y-expected.y)>1e-9) {
  throw new Error("Incorrect cubic Bezier midpoint: " + JSON.stringify(mid));
}
console.log("PASS: cubic label midpoint is consistent");
"""
        completed = subprocess.run(
            [node, "-e", script], capture_output=True, text=True, check=False
        )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)

    def test_node_categories_have_color_and_shape_distinction(self):
        document = render_explorer_document(self.model)
        self.assertIn(".node-swatch.function{border-color:#0072B2!important", document)
        self.assertIn("transform:rotate(45deg)!important", document)
        self.assertIn(".graph-node.asset path.node-body", document)
        self.assertIn('String(n.declaration_kind||n.type||"node").replaceAll("_"," ")', document)

        function_outer = (LOWKEY / "protocol_graph_assets" / "70270.svg").read_text(encoding="utf-8")
        asset_outer = (LOWKEY / "protocol_graph_assets" / "fe3b0.svg").read_text(encoding="utf-8")
        function_core = (LOWKEY / "protocol_graph_assets" / "79ef6.svg").read_text(encoding="utf-8")
        asset_core = (LOWKEY / "protocol_graph_assets" / "5e18f.svg").read_text(encoding="utf-8")
        self.assertIn("#0072B2", function_outer + function_core)
        self.assertIn("#E69F00", asset_outer + asset_core)
        self.assertIn("<path", asset_outer + asset_core)
        self.assertNotIn("<circle", asset_outer + asset_core)

    def test_collapsed_inspector_and_workspace_footer_do_not_reserve_space(self):
        document = render_explorer_document(self.model)
        self.assertIn(".app.inspector-collapsed{--inspector-width:0px!important}", document)
        self.assertIn(".app.inspector-collapsed .right{width:0!important", document)
        self.assertIn(".app{grid-template-rows:minmax(0,1fr)!important}", document)
        self.assertIn(".workspace-footer{display:none!important}", document)
        self.assertIn(".app.explorer-collapsed{", document)
        self.assertIn("--explorer-width:0px!important", document)
        self.assertIn("grid-template-columns:58px minmax(0,1fr) var(--inspector-width)!important", document)
        self.assertIn(".app.explorer-collapsed .center{grid-column:2!important", document)
        self.assertIn(".app.inspector-collapsed .center{grid-column:3!important", document)
        self.assertIn(".app.explorer-collapsed.inspector-collapsed{", document)
        self.assertIn("grid-template-columns:58px minmax(0,1fr)!important", document)
        self.assertIn(".app.explorer-collapsed .left{", document)
        self.assertIn("display:none!important;width:0!important", document)
        self.assertIn(".app.flow-workspace-active .left{display:none!important", document)
        self.assertIn(".app.flow-workspace-active .activity-rail{grid-column:1!important", document)
        self.assertIn(".app.flow-workspace-active .center{grid-column:2!important", document)
        self.assertIn(".app.flow-workspace-active .right{", document)
        self.assertIn("grid-column:3!important;grid-row:1!important", document)
        self.assertIn("grid-template-columns:58px minmax(0,1fr) var(--flow-inspector-width,340px)!important", document)
        self.assertIn("grid-template-columns:48px minmax(0,1fr) var(--flow-inspector-width,300px)!important", document)
        self.assertNotIn("grid-template-columns:58px 0 minmax(0,1fr) var(--flow-inspector-width,340px)!important", document)
        self.assertNotIn("grid-template-columns:48px 0 minmax(0,1fr) var(--flow-inspector-width,300px)!important", document)

    def test_layered_layout_filters_and_scope_navigation_are_available(self):
        document = render_explorer_document(self.model)
        self.assertIn('value="layered">Layered · flow direction</option>', document)
        self.assertIn('value="neural">Neural · connection depth</option>', document)
        self.assertIn('if(layoutMode==="neural")', document)
        self.assertIn('function relationshipBeginnerExplanation(edge)', document)
        self.assertIn('WHY IT MATTERS', document)
        self.assertIn('WHAT HAPPENS', document)
        self.assertIn('HOW WE KNOW', document)
        self.assertIn('let mode="graph",layoutMode="layered"', document)
        self.assertIn('if(layoutMode==="layered")', document)
        self.assertIn("outgoingNeighbors", document)
        self.assertIn("incomingNeighbors", document)
        self.assertIn('id="graph-filter-toggle"', document)
        self.assertIn('id="graph-filter-popover"', document)
        for key in ("functions", "modifiers", "storage-nodes", "assets-nodes", "types", "events", "errors", "external-nodes"):
            self.assertIn('data-filter="' + key + '"', document)
        self.assertIn('id="scope-breadcrumb"', document)
        self.assertIn("function renderScopeBreadcrumb()", document)

    def test_selected_relationship_keeps_details_visible_and_shows_neighboring_edges(self):
        document = render_explorer_document(self.model)
        self.assertIn('id="selected-path-context"', document)
        self.assertIn("OTHER LINKS", document)
        self.assertIn('setRightTab("details")', document)
        self.assertIn('if(panelTitle)panelTitle.textContent="LINK DETAILS";', document)
        self.assertIn('button', document)
        self.assertIn('Open call site in source', document)
        self.assertIn("function addRelationship(edge,parent)", document)
        self.assertIn("renderEdges.filter(function(edge)", document)
        self.assertIn("See how we know", document)

    def test_entrypoint_model_includes_receive_fallback_and_excludes_constructor(self):
        (self.root / "src" / "Entrypoints.sol").write_text(
            """
            pragma solidity ^0.8.20;
            contract Entrypoints {
                constructor() {}
                receive() external payable {}
                fallback() external payable {}
                function execute() external {}
                function inspect() external view returns (uint256) { return 1; }
            }
            """,
            encoding="utf-8",
        )
        index = build_source_index(self.root, use_cache=False)
        model = build_explorer_model(index, root=self.root)
        functions = {
            item["name"]: item
            for item in model["nodes"]
            if item.get("contract") == "Entrypoints" and item["type"] == "function"
        }
        self.assertTrue(functions["receive"]["entrypoint"])
        self.assertEqual(functions["receive"]["entrypoint_kind"], "receive")
        self.assertTrue(functions["fallback"]["entrypoint"])
        self.assertEqual(functions["fallback"]["entrypoint_kind"], "fallback")
        self.assertTrue(functions["execute"]["entrypoint"])
        self.assertEqual(functions["execute"]["entrypoint_kind"], "function")
        self.assertTrue(functions["inspect"]["entrypoint"])
        self.assertFalse(functions["constructor"]["entrypoint"])
        self.assertIsNone(functions["constructor"]["entrypoint_kind"])

    def test_nested_struct_enum_udvt_parameter_return_and_state_types_are_navigable(self):
        source = """
        pragma solidity ^0.8.20;
        type Wad is uint256;
        contract TypeInspector {
            struct Inner { Wad amount; }
            struct Outer { Inner inner; }
            enum Status { Pending, Complete }
            struct Receipt { Status status; Outer data; }
            Outer private cached;
            function submit(Outer calldata request) external returns (Receipt memory result) {
                return result;
            }
        }
        """
        (self.root / "src" / "Types.sol").write_text(source, encoding="utf-8")
        index = build_source_index(self.root, use_cache=False)
        model = build_explorer_model(index, root=self.root)

        by_name = {
            (item["kind"], item["name"], item.get("contract") or ""): item
            for item in model["nodes"]
        }
        wad = by_name[("user_defined_value_type", "Wad", "")]
        inner = by_name[("struct", "Inner", "TypeInspector")]
        outer = by_name[("struct", "Outer", "TypeInspector")]
        status = by_name[("enum", "Status", "TypeInspector")]
        receipt = by_name[("struct", "Receipt", "TypeInspector")]

        def has_type_edge(source_node, target_node, **detail):
            return any(
                edge["kind"] == "USES_TYPE"
                and edge["source"] == source_node["id"]
                and edge["target"] == target_node["id"]
                and all(edge["details"].get(key) == value for key, value in detail.items())
                for edge in model["edges"]
            )

        inner_amount = next(
            item for item in model["nodes"]
            if item["kind"] == "struct_field" and item["name"] == "amount" and item.get("struct") == "Inner"
        )
        outer_inner = next(
            item for item in model["nodes"]
            if item["kind"] == "struct_field" and item["name"] == "inner" and item.get("struct") == "Outer"
        )
        receipt_status = next(
            item for item in model["nodes"]
            if item["kind"] == "struct_field" and item["name"] == "status" and item.get("struct") == "Receipt"
        )
        cached = next(
            item for item in model["nodes"]
            if item["kind"] == "state_variable" and item["name"] == "cached"
        )
        submit = next(
            item for item in model["nodes"]
            if item["kind"] == "function" and item.get("contract") == "TypeInspector" and item["name"] == "submit"
        )

        self.assertEqual(wad["underlying_type"], "uint256")
        self.assertEqual(inner_amount["type_text"], "Wad")
        self.assertEqual(outer_inner["type_text"], "Inner")
        self.assertEqual(receipt_status["type_text"], "Status")
        self.assertTrue(has_type_edge(inner_amount, wad))
        self.assertTrue(has_type_edge(outer_inner, inner))
        self.assertTrue(has_type_edge(receipt_status, status))
        self.assertTrue(has_type_edge(cached, outer))
        self.assertTrue(has_type_edge(submit, outer, parameter="request"))
        self.assertTrue(has_type_edge(submit, receipt, return_index=1))
        self.assertEqual(submit["return_parameters"][0]["declared_type"], "Receipt memory")
        self.assertTrue(any(item["type"] == "enum_value" and item["name"] == "Complete" for item in model["nodes"]))

    def test_compiler_c3_linearization_and_override_facts_are_exposed_without_guessing(self):
        source = """
        pragma solidity ^0.8.20;
        contract DispatchBase {
            function run(uint256 value) public virtual {}
        }
        contract DispatchLeft is DispatchBase {
            function run(uint256 value) public virtual override {}
        }
        contract DispatchRight is DispatchBase {
            function run(uint256 value) public virtual override {}
        }
        contract DispatchFinal is DispatchLeft, DispatchRight {
            function run(uint256 value) public override(DispatchLeft, DispatchRight) {}
        }
        """
        path = self.root / "src" / "Dispatch.sol"
        path.write_text(source, encoding="utf-8")
        index = build_source_index(self.root, use_cache=False)

        contract_ids = {
            name: "ast-contract:" + name
            for name in ("DispatchBase", "DispatchLeft", "DispatchRight", "DispatchFinal")
        }
        expected_order = {
            "DispatchBase": ["DispatchBase"],
            "DispatchLeft": ["DispatchLeft", "DispatchBase"],
            "DispatchRight": ["DispatchRight", "DispatchBase"],
            "DispatchFinal": ["DispatchFinal", "DispatchRight", "DispatchLeft", "DispatchBase"],
        }
        compiler_nodes = []
        for name, order in expected_order.items():
            compiler_nodes.append({
                "id": contract_ids[name],
                "kind": "contract",
                "name": name,
                "source": "src/Dispatch.sol",
                "linearized_base_ids": list(range(len(order))),
                "linearized_base_contracts": [contract_ids[item] for item in order],
            })

        function_ids = {
            name: "ast-function:" + name
            for name in ("DispatchBase", "DispatchLeft", "DispatchRight", "DispatchFinal")
        }
        for index_number, name in enumerate(function_ids):
            signature_start = source.index("function run", source.index("contract " + name))
            compiler_nodes.append({
                "id": function_ids[name],
                "compiler_id": 100 + index_number,
                "kind": "function",
                "name": "run",
                "signature": "run(uint256)",
                "contract": contract_ids[name],
                "source": "src/Dispatch.sol",
                "source_span": str(len(source[:signature_start].encode("utf-8"))) + ":40:0",
                "is_virtual": name != "DispatchFinal",
                "has_override_specifier": name != "DispatchBase",
                "base_function_ids": [function_ids["DispatchBase"]] if name != "DispatchBase" else [],
            })

        final_function_start = source.index("function run", source.index("contract DispatchFinal"))
        compiler_graph = {
            "status": "AST_OBSERVED",
            "accepted_builds": 1,
            "compiler_versions": ["0.8.20"],
            "limitations": [],
            "nodes": compiler_nodes,
            "edges": [{
                "kind": "compiler_override_candidate",
                "source": function_ids["DispatchFinal"],
                "target": function_ids["DispatchBase"],
                "source_span": str(len(source[:final_function_start].encode("utf-8"))) + ":40:0",
                "certainty": "compiler_declared_base_function",
            }],
        }
        with unittest.mock.patch.object(protocol_graph, "compiler_ast_graph", return_value=compiler_graph):
            model = build_explorer_model(index, root=self.root)

        declarations = {
            item["name"]: item for item in model["nodes"] if item["type"] == "declaration"
        }
        final = declarations["DispatchFinal"]
        self.assertEqual(final["c3_status"], "COMPILER_AST")
        self.assertEqual(
            [item["name"] for item in final["c3_linearization"]],
            expected_order["DispatchFinal"],
        )
        self.assertEqual(
            [item["rank"] for item in final["c3_linearization"]],
            [1, 2, 3, 4],
        )

        final_function = next(
            item for item in model["nodes"]
            if item["type"] == "function" and item["contract"] == "DispatchFinal"
        )
        self.assertIn("compiler_dispatch", final_function)
        self.assertFalse(final_function["compiler_dispatch"]["is_virtual"])
        self.assertTrue(final_function["compiler_dispatch"]["has_override_specifier"])
        override = next(
            edge for edge in model["edges"]
            if edge["kind"] == "OVERRIDES" and edge["source"] == final_function["id"]
        )
        self.assertEqual(override["evidence"], "COMPILER_AST")
        self.assertEqual(override["file"], "src/Dispatch.sol")
        self.assertEqual(override["line"], source[:final_function_start].count("\n") + 1)

    def test_validated_runtime_traces_join_the_canvas_without_guessing_source_identity(self):
        audit = self.root / ".audit"
        audit.mkdir()
        accessor = "0x1111111111111111111111111111111111111111"
        account = "0x2222222222222222222222222222222222222222"
        (audit / "trace.json").write_text(
            json.dumps({
                "run_id": "fixture-local-run",
                "network_identity": {"chain_id": 31337, "genesis_hash": "0x" + "ab" * 32},
                "canonical_trace_events": [{
                    "seq": 0,
                    "backend": "anvil-calltracer",
                    "kind": "CALL",
                    "accessor": accessor,
                    "account": account,
                    "depth": 1,
                    "value": "0x0",
                    "selector": "0x12345678",
                    "calldata": "0x12345678",
                    "reverted": False,
                    "storage": None,
                    "storage_support": "declared_only",
                }],
            }),
            encoding="utf-8",
        )

        model = build_explorer_model(self.index, root=self.root)
        runtime_nodes = {
            item["runtime_address"]: item
            for item in model["nodes"]
            if item.get("kind") == "runtime_address"
        }
        runtime_edges = [
            edge for edge in model["edges"]
            if edge.get("kind") == "RUNTIME_CALL_OBSERVED"
        ]
        source_contract_ids = {
            item["id"] for item in model["nodes"] if item.get("type") == "declaration"
        }

        self.assertEqual(set(runtime_nodes), {accessor, account})
        self.assertEqual(len(runtime_edges), 1)
        edge = runtime_edges[0]
        self.assertEqual(edge["evidence"], "RUNTIME_TRACE")
        self.assertEqual(edge["resolution"], "OBSERVED")
        self.assertEqual(edge["details"]["run_id"], "fixture-local-run")
        self.assertEqual(edge["details"]["artifact"], ".audit/trace.json")
        self.assertEqual(edge["details"]["seq"], 0)
        self.assertEqual(edge["details"]["selector"], "0x12345678")
        self.assertTrue({edge["source"], edge["target"]}.isdisjoint(source_contract_ids))
        self.assertEqual(
            model["runtime_trace"]["source_join"],
            "UNAVAILABLE_WITHOUT_VERIFIED_DEPLOYMENT_AND_NETWORK_IDENTITY",
        )
        self.assertEqual(model["runtime_trace"]["observations"], 1)
        self.assertTrue(any(group.get("runtime_endpoint") for group in model["groups"]))

        html = render_explorer_document(model)
        self.assertIn('data-edge="RUNTIME_CALL_OBSERVED"', html)
        self.assertIn("RUNTIME_CALL_OBSERVED", html)
        self.assertIn("Source mapping: unavailable", html)

    def test_malformed_runtime_trace_stream_is_rejected_and_never_drawn(self):
        audit = self.root / ".audit"
        audit.mkdir()
        (audit / "bad-trace.json").write_text(
            json.dumps({
                "canonical_trace_events": [{
                    "seq": 4,
                    "backend": "anvil-calltracer",
                    "kind": "CALL",
                    "accessor": "0x1111111111111111111111111111111111111111",
                    "account": "0x2222222222222222222222222222222222222222",
                    "depth": 1,
                    "value": "0x0",
                    "selector": "0x12345678",
                    "calldata": "0x12345678",
                    "reverted": False,
                    "storage": None,
                    "storage_support": "declared_only",
                }],
            }),
            encoding="utf-8",
        )

        model = build_explorer_model(self.index, root=self.root)
        self.assertEqual(model["runtime_trace"]["streams"], 0)
        self.assertEqual(model["runtime_trace"]["observations"], 0)
        self.assertTrue(model["runtime_trace"]["rejected"])
        self.assertFalse(any(item.get("kind") == "runtime_address" for item in model["nodes"]))
        self.assertFalse(any(edge.get("kind") == "RUNTIME_CALL_OBSERVED" for edge in model["edges"]))

    def test_c3_virtual_dispatch_is_a_context_candidate_and_super_calls_are_not_rewritten(self):
        source = """
        pragma solidity ^0.8.20;
        contract DispatchBase {
            function run(uint256 value) public view virtual returns (uint256) {
                return value;
            }
        }
        contract DispatchMiddle is DispatchBase {
            function run(uint256 value) public view virtual override returns (uint256) {
                return value + 1;
            }
        }
        contract DispatchFinal is DispatchMiddle {
            function read(uint256 value) external view returns (uint256) {
                return run(value);
            }
            function readViaSuper(uint256 value) external view returns (uint256) {
                return super.run(value);
            }
        }
        """
        path = self.root / "src" / "Dispatch.sol"
        path.write_text(source, encoding="utf-8")
        index = build_source_index(self.root, use_cache=False)

        raw_nodes = {item["id"]: item for item in index["nodes"]}
        caller = next(item for item in raw_nodes.values() if item.get("qualified_name") == "DispatchFinal.read(uint256)")
        super_caller = next(item for item in raw_nodes.values() if item.get("qualified_name") == "DispatchFinal.readViaSuper(uint256)")
        base = next(item for item in raw_nodes.values() if item.get("qualified_name") == "DispatchBase.run(uint256)")
        middle = next(item for item in raw_nodes.values() if item.get("qualified_name") == "DispatchMiddle.run(uint256)")
        virtual_call = next(
            edge for edge in index["edges"]
            if edge.get("kind") == "CALLS" and edge.get("from") == caller["id"]
        )
        super_call = next(
            edge for edge in index["edges"]
            if edge.get("kind") == "CALLS" and edge.get("from") == super_caller["id"]
        )

        # Model a conservative lexical target and a distinct compiler call
        # reference so the adapter must use the caller's actual C3 ordering.
        virtual_call["to"] = base["id"]
        virtual_call["resolution"] = "INFERRED"
        virtual_call["dispatch"] = "VIRTUAL"
        virtual_call["implementation_resolution"] = "UNRESOLVED"
        virtual_call["detail"] = "Virtual implementation depends on the runtime type."
        super_call["to"] = middle["id"]
        super_call["dispatch"] = "SUPER"
        super_call["implementation_resolution"] = "DIRECT"

        contract_ids = {
            "DispatchBase": "ast-contract:DispatchBase",
            "DispatchMiddle": "ast-contract:DispatchMiddle",
            "DispatchFinal": "ast-contract:DispatchFinal",
        }
        expected_c3 = {
            "DispatchBase": ["DispatchBase"],
            "DispatchMiddle": ["DispatchMiddle", "DispatchBase"],
            "DispatchFinal": ["DispatchFinal", "DispatchMiddle", "DispatchBase"],
        }
        compiler_nodes = []
        for name, linearized in expected_c3.items():
            compiler_nodes.append({
                "id": contract_ids[name],
                "kind": "contract",
                "name": name,
                "source": "src/Dispatch.sol",
                "abstract": False,
                "linearized_base_ids": list(range(len(linearized))),
                "linearized_base_contracts": [contract_ids[item] for item in linearized],
            })

        function_specs = [
            ("base-run", 10, "run", "run(uint256)", "DispatchBase", True, False, [], True),
            ("middle-run", 11, "run", "run(uint256)", "DispatchMiddle", True, True, [10], True),
            ("final-read", 12, "read", "read(uint256)", "DispatchFinal", False, False, [], True),
            ("final-super-read", 13, "readViaSuper", "readViaSuper(uint256)", "DispatchFinal", False, False, [], True),
        ]
        compiler_function_ids = {}
        for suffix, compiler_id, name, signature, owner, is_virtual, has_override, bases, implemented in function_specs:
            function_start = source.index("function " + name, source.index("contract " + owner))
            compiler_id_value = "ast-function:" + suffix
            compiler_function_ids[suffix] = compiler_id_value
            compiler_nodes.append({
                "id": compiler_id_value,
                "compiler_id": compiler_id,
                "kind": "function",
                "name": name,
                "signature": signature,
                "contract": contract_ids[owner],
                "source": "src/Dispatch.sol",
                "source_span": str(len(source[:function_start].encode("utf-8"))) + ":40:0",
                "is_virtual": is_virtual,
                "has_override_specifier": has_override,
                "base_function_ids": bases,
                "implemented": implemented,
            })

        virtual_call_offset = source.index("run(value)", source.index("function read("))
        super_call_offset = source.index("super.run(value)")
        compiler_graph = {
            "status": "AST_OBSERVED",
            "accepted_builds": 1,
            "compiler_versions": ["0.8.20"],
            "limitations": [],
            "nodes": compiler_nodes,
            "edges": [
                {
                    "kind": "compiler_override_candidate",
                    "source": compiler_function_ids["middle-run"],
                    "target": compiler_function_ids["base-run"],
                    "source_span": str(len(source[:source.index("function run", source.index("contract DispatchMiddle"))].encode("utf-8"))) + ":40:0",
                    "certainty": "compiler_declared_base_function",
                },
                {
                    "kind": "compiler_call_candidate",
                    "source": compiler_function_ids["final-read"],
                    "target": compiler_function_ids["base-run"],
                    "source_span": str(len(source[:virtual_call_offset].encode("utf-8"))) + ":10:0",
                },
                {
                    "kind": "compiler_call_candidate",
                    "source": compiler_function_ids["final-super-read"],
                    "target": compiler_function_ids["middle-run"],
                    "source_span": str(len(source[:super_call_offset].encode("utf-8"))) + ":20:0",
                },
            ],
        }
        with unittest.mock.patch.object(protocol_graph, "compiler_ast_graph", return_value=compiler_graph):
            model = build_explorer_model(index, root=self.root)

        ui = {
            item.get("qualified_name"): item
            for item in model["nodes"] if item.get("type") == "function"
        }
        dispatch_edges = [
            edge for edge in model["edges"]
            if edge.get("kind") == "VIRTUAL_DISPATCH_CANDIDATE"
        ]
        self.assertEqual(len(dispatch_edges), 1)
        dispatch = dispatch_edges[0]
        self.assertEqual(dispatch["source"], ui["DispatchFinal.read(uint256)"]["id"])
        self.assertEqual(dispatch["target"], ui["DispatchMiddle.run(uint256)"]["id"])
        self.assertEqual(dispatch["evidence"], "COMPILER_AST")
        self.assertEqual(dispatch["resolution"], "C3_CONTEXT_CANDIDATE")
        self.assertEqual(dispatch["implementation_resolution"], "C3_CONTEXT_CANDIDATE")
        self.assertEqual(dispatch["details"]["runtime_dispatch_status"], "UNRESOLVED")

        # The original source relationship must not be overwritten with the
        # candidate. A super call must remain on its own compiler-resolved path.
        original = next(
            edge for edge in model["edges"]
            if edge.get("kind") == "CALLS"
            and edge.get("source") == ui["DispatchFinal.read(uint256)"]["id"]
        )
        self.assertEqual(original["target"], ui["DispatchBase.run(uint256)"]["id"])
        self.assertEqual(original["implementation_resolution"], "UNRESOLVED")
        self.assertTrue(any(
            edge.get("kind") == "CALLS"
            and edge.get("source") == ui["DispatchFinal.readViaSuper(uint256)"]["id"]
            and edge.get("target") == ui["DispatchMiddle.run(uint256)"]["id"]
            for edge in model["edges"]
        ))

    def test_uploaded_files_keep_project_paths_and_reject_traversal(self):
        destination = self.root / "uploaded"
        write_uploaded_files(
            [
                {"path": "example/foundry.toml", "content": '[profile.default]\nsrc = "src"\n'},
                {"path": "example/src/Sample.sol", "content": "pragma solidity ^0.8.20; contract Sample {}"},
            ],
            destination,
        )
        self.assertTrue((destination / "foundry.toml").is_file())
        self.assertTrue((destination / "src" / "Sample.sol").is_file())
        with self.assertRaises(ValueError):
            write_uploaded_files(
                [{"path": "../outside.sol", "content": "contract Bad {}"}],
                destination / "bad",
            )

    def test_upload_does_not_strip_real_src_directory(self):
        destination = self.root / "src-root-upload"
        write_uploaded_files(
            [{"path": "src/OnlySource.sol", "content": "pragma solidity ^0.8.20; contract OnlySource {}"}],
            destination,
        )
        self.assertTrue((destination / "src" / "OnlySource.sol").is_file())
        self.assertFalse((destination / "OnlySource.sol").exists())

    def test_zip_import_skips_docs_but_rejects_traversal(self):
        archive = self.root / "good.zip"
        with zipfile.ZipFile(archive, "w") as bundle:
            bundle.writestr("example/README.md", "# Example")
            bundle.writestr("example/.github/workflows/ci.yml", "name: CI")
            bundle.writestr("example/foundry.toml", '[profile.default]\nsrc = "src"\n')
            bundle.writestr("example/src/Sample.sol", "pragma solidity ^0.8.20; contract Sample {}")
        destination = self.root / "unzipped"
        extract_source_archive(archive, destination)
        self.assertTrue((destination / "foundry.toml").is_file())
        self.assertTrue((destination / "src" / "Sample.sol").is_file())
        self.assertFalse((destination / "README.md").exists())

        malicious = self.root / "bad.zip"
        with zipfile.ZipFile(malicious, "w") as bundle:
            bundle.writestr("../escape.sol", "contract Escape {}")
        with self.assertRaises(ValueError):
            extract_source_archive(malicious, self.root / "bad-extract")

    def test_archive_cli_exports_the_same_explorer_graph(self):
        archive = self.root / "cli-project.zip"
        with zipfile.ZipFile(archive, "w") as bundle:
            bundle.writestr("project/foundry.toml", '[profile.default]\nsrc = "src"\n')
            bundle.writestr("project/src/Imported.sol", "pragma solidity ^0.8.20; contract Imported {}")
            bundle.writestr("project/README.md", "Project documentation")
        output = self.root / "imported-graph.html"
        import io
        from contextlib import redirect_stdout
        capture = io.StringIO()
        with redirect_stdout(capture):
            status = main(["link", "--archive", str(archive), "--format", "html", "--output", str(output)])
        self.assertEqual(status, 0, capture.getvalue())
        self.assertTrue(output.is_file())
        document = output.read_text(encoding="utf-8")
        self.assertIn("PROTOCOL GRAPH", document)
        self.assertIn("Imported", document)

    def test_zip_import_checks_actual_decompressed_length(self):
        class FakeInfo:
            filename = "src/Mismatch.sol"
            external_attr = 0
            file_size = 3

            @staticmethod
            def is_dir():
                return False

        class FakeZip:
            def __init__(self, _path):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            @staticmethod
            def infolist():
                return [FakeInfo()]

            @staticmethod
            def open(_info):
                return io.BytesIO(b"longer than metadata")

        with unittest.mock.patch.object(source_explorer.zipfile, "ZipFile", FakeZip):
            with self.assertRaisesRegex(ValueError, "inconsistent ZIP size metadata"):
                extract_source_archive(self.root / "unused.zip", self.root / "mismatch")

    def test_local_source_api_serves_only_contained_solidity_paths(self):
        server = create_explorer_server(self.index, root=self.root, port=0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            host, port = server.server_address[:2]
            base = f"http://{host}:{port}"
            with urllib.request.urlopen(base + "/api/source?path=src%2FProtocol.sol", timeout=5) as response:
                source = json.loads(response.read())
            self.assertEqual(source["path"], "src/Protocol.sol")
            self.assertEqual(source["status"], "SERVED_LOCAL")
            self.assertIn("contract Protocol", source["content"])
            self.assertEqual(source["sha256"], hashlib.sha256((self.root / "src" / "Protocol.sol").read_bytes()).hexdigest())

            outside = self.root.parent / "lowkey-outside-source.sol"
            outside.write_text("contract Outside {}", encoding="utf-8")
            escaped = self.root / "src" / "Escaped.sol"
            escaped.symlink_to(outside)
            for unsafe in ("../outside.sol", "/etc/passwd.sol", "src\\\\..\\\\outside.sol", "foundry.toml", "src/Escaped.sol"):
                with self.subTest(unsafe=unsafe):
                    url = base + "/api/source?path=" + urllib.parse.quote(unsafe, safe="")
                    with self.assertRaises(urllib.error.HTTPError) as error:
                        urllib.request.urlopen(url, timeout=5)
                    self.assertEqual(error.exception.code, 400)
        finally:
            server.shutdown()
            thread.join(timeout=5)
            server.server_close()

    def test_project_workspace_api_persists_interface_assumptions_merge_safely(self):
        interface = next(
            item for item in self.model["nodes"]
            if item["type"] == "declaration" and item["declaration_kind"] == "interface"
        )
        implementation = next(
            item for item in self.model["nodes"]
            if item["type"] == "declaration" and item["declaration_kind"] == "contract"
        )
        audit = self.root / ".audit"
        audit.mkdir()
        context_path = audit / "context.json"
        context_path.write_text(json.dumps({
            "schema_version": 1,
            "project": {"root": str(self.root), "name": self.root.name},
            "target": {"address": "0x" + "1" * 40, "contract": "Protocol", "artifact": None},
            "custom_preserved_marker": {"keep": True},
        }), encoding="utf-8")

        server = create_explorer_server(self.index, root=self.root, port=0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            host, port = server.server_address[:2]
            base = f"http://{host}:{port}"
            payload = {
                "version": 1,
                "workspace_key": self.model["workspace_key"],
                "interface_bindings": [[interface["id"], implementation["id"]]],
                "scope_preferences": {
                    "include_support_sources": True,
                    "inline_libraries": False,
                    "excluded_contract_ids": [implementation["id"]],
                    "excluded_path_prefixes": ["test/fixtures"],
                },
            }
            request = urllib.request.Request(
                base + "/api/workspace",
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(request, timeout=5) as response:
                saved = json.loads(response.read())
            self.assertTrue(saved["ok"])
            self.assertTrue(saved["persisted"])
            self.assertEqual(saved["workspace"]["interface_bindings"], [[interface["id"], implementation["id"]]])
            self.assertEqual(saved["workspace"]["scope_preferences"], {
                "include_support_sources": True,
                "inline_libraries": False,
                "excluded_contract_ids": [implementation["id"]],
                "excluded_path_prefixes": ["test/fixtures"],
            })

            with urllib.request.urlopen(base + "/api/workspace", timeout=5) as response:
                loaded = json.loads(response.read())
            self.assertEqual(loaded["interface_bindings"], [[interface["id"], implementation["id"]]])
            self.assertFalse(loaded["scope_preferences"]["inline_libraries"])
            self.assertEqual(loaded["scope_preferences"]["excluded_path_prefixes"], ["test/fixtures"])

            persisted = json.loads(context_path.read_text(encoding="utf-8"))
            self.assertEqual(persisted["target"]["address"], "0x" + "1" * 40)
            self.assertEqual(persisted["custom_preserved_marker"], {"keep": True})
            self.assertEqual(persisted["protocol_graph_workspace"]["interface_bindings"], [[interface["id"], implementation["id"]]])
            self.assertEqual(persisted["protocol_graph_workspace"]["scope_preferences"]["excluded_contract_ids"], [implementation["id"]])
            self.assertFalse(persisted["protocol_graph_workspace"]["scope_preferences"]["inline_libraries"])

            invalid = dict(payload)
            invalid["interface_bindings"] = [[interface["id"], interface["id"]]]
            request = urllib.request.Request(
                base + "/api/workspace",
                data=json.dumps(invalid).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as error:
                urllib.request.urlopen(request, timeout=5)
            self.assertEqual(error.exception.code, 400)

            invalid_scope = dict(payload)
            invalid_scope["scope_preferences"] = {
                "include_support_sources": False,
                "inline_libraries": True,
                "excluded_contract_ids": [implementation["id"]],
                "excluded_path_prefixes": ["../outside"],
            }
            request = urllib.request.Request(
                base + "/api/workspace",
                data=json.dumps(invalid_scope).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as scope_error:
                urllib.request.urlopen(request, timeout=5)
            self.assertEqual(scope_error.exception.code, 400)

            invalid_contract_scope = dict(payload)
            invalid_contract_scope["scope_preferences"] = {
                "include_support_sources": False,
                "inline_libraries": True,
                "excluded_contract_ids": [interface["id"]],
                "excluded_path_prefixes": ["test/fixtures"],
            }
            request = urllib.request.Request(
                base + "/api/workspace",
                data=json.dumps(invalid_contract_scope).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as contract_scope_error:
                urllib.request.urlopen(request, timeout=5)
            self.assertEqual(contract_scope_error.exception.code, 400)
        finally:
            server.shutdown()
            thread.join(timeout=5)
            server.server_close()

    def test_github_url_validation_is_strict(self):
        self.assertEqual(
            validate_github_url("https://github.com/gmx-io/gmx-contracts"),
            "https://github.com/gmx-io/gmx-contracts.git",
        )
        for invalid in (
            "http://github.com/owner/repo",
            "https://github.com.evil.example/owner/repo",
            "https://user:pass@github.com/owner/repo",
            "https://github.com/owner/repo?token=secret",
            "https://github.com/owner",
        ):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    validate_github_url(invalid)

    def test_local_workspace_server_health_and_file_import_api(self):
        server = create_explorer_server(self.index, root=self.root, port=0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            host, port = server.server_address[:2]
            base = f"http://{host}:{port}"
            with urllib.request.urlopen(base + "/health", timeout=5) as response:
                self.assertEqual(json.loads(response.read())["service"], "lowkey-local-source-workspace")

            body = json.dumps({
                "name": "Uploaded",
                "files": [{
                    "path": "Sample.sol",
                    "content": "pragma solidity ^0.8.20; contract Sample { uint256 public value; }",
                }],
            }).encode("utf-8")
            request = urllib.request.Request(
                base + "/api/import",
                data=body,
                headers={"Content-Type": "application/json", "Origin": base},
                method="POST",
            )
            with urllib.request.urlopen(request, timeout=20) as response:
                payload = json.loads(response.read())
            self.assertEqual(payload["graph"]["schema_version"], 2)
            self.assertTrue(any(n["label"] == "Sample" for n in payload["graph"]["nodes"]))
            imported_source = next(item for item in payload["graph"]["sources"] if item["path"] == "Sample.sol")
            self.assertEqual(imported_source["status"], "EMBEDDED")
            self.assertIn("contract Sample", imported_source["content"])
        finally:
            server.shutdown()
            thread.join(timeout=5)
            server.server_close()


if __name__ == "__main__":
    unittest.main()
