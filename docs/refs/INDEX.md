# Lowkey research reference index

These are primary protocol specifications and implementation references used to define the P0 compatibility checks. They are reference material, not proof that a capability passed its acceptance gate.

| url | class | gives | phase | fetched_at |
|---|---|---|---|---|
| https://docs.soliditylang.org/en/latest/abi-spec.html | language_spec | ABI selector, typed argument encoding, dynamic/fixed arrays and tuple rules | P0 | 2026-11-29 |
| https://eips.ethereum.org/EIPS/eip-20 | standard | ERC-20 transfer/approval interface and boolean return convention | P0 | 2026-11-29 |
| https://eips.ethereum.org/EIPS/eip-777 | standard | ERC-777 recipient hook: `tokensReceived` | P0 | 2026-11-29 |
| https://eips.ethereum.org/EIPS/eip-1820 | standard | Interface implementer registry and recipient registration handshake | P0 | 2026-11-29 |
| https://eips.ethereum.org/EIPS/eip-1155 | standard | ERC-1155 single/batch receiver selectors and ERC-165 support | P0 | 2026-11-29 |
| https://eips.ethereum.org/EIPS/eip-721 | standard | ERC-721 safe-transfer receiver selector | P0 | 2026-11-29 |
| https://docs.openzeppelin.com/contracts/5.x/api/token/erc20#SafeERC20 | implementation_docs | Optional-return ERC-20 calls and safe approval handling patterns | P0 | 2026-11-05 |
| https://github.com/OpenZeppelin/openzeppelin-contracts/blob/master/contracts/token/ERC20/extensions/IERC20Metadata.sol | implementation | Optional ERC-20 metadata interface including `decimals()` | P0 | 2026-11-05 |

## Verified P0 source excerpts

Retrieved from the primary standards/specification pages on 2026-11-29. These short excerpts support fixture and ABI behavior; the executable acceptance reports remain the evidence that Lowkey actually exercised the behavior.

| Source | Location | Verbatim excerpt | Applied acceptance |
|---|---|---|---|
| [ERC-20](https://eips.ethereum.org/EIPS/eip-20) | Notes, line 44 | “Callers MUST handle false” | Safe approval must reject false and malformed return values. |
| [ERC-20](https://eips.ethereum.org/EIPS/eip-20) | decimals, lines 62–68 | “OPTIONAL” | Missing or malformed decimals metadata must not be treated as verified metadata. |
| [ERC-777](https://eips.ethereum.org/EIPS/eip-777) | ERC777TokensRecipient, lines 652–665 | “register … via ERC-1820” | Receiver registration is tested through ERC-1820 and the real tokensReceived callback. |
| [ERC-777](https://eips.ethereum.org/EIPS/eip-777) | Hook rules, lines 698–703 | “MUST be called after the state is updated” | Fixture asserts callback execution and receiver balance/state after transfer. |
| [ERC-1820](https://eips.ethereum.org/EIPS/eip-1820) | setInterfaceImplementer, lines 406–415 | “Only the manager … can set it” | Fixture registers the correct recipient implementer through the registry. |
| [ERC-1155](https://eips.ethereum.org/EIPS/eip-1155) | Receiver rules, lines 305–317 | “anything other than … magic value … MUST be reverted” | Single and batch receivers return the expected selectors; rejection paths fail closed. |
| [ERC-721](https://eips.ethereum.org/EIPS/eip-721) | Receiver interface, lines 172–175 | onERC721Received(address,address,uint256,bytes) | Receiver callback selector is invoked and verified by the fixture. |
| [Solidity ABI specification](https://docs.soliditylang.org/en/latest/abi-spec.html) | Basic design, lines 7–13 | “encoding is not self describing” | Setup arguments are selected and encoded from the verified target ABI and canonical function selector. |
| [Solidity ABI specification](https://docs.soliditylang.org/en/latest/abi-spec.html) | Types, lines 43–49 | “fixed-length array of M elements” | address[2] fixture requires exactly two ABI elements. |
