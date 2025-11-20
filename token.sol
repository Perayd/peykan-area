// SPDX-License-Identifier: MIT
pragma solidity ^0.8.18;

/*
  Peykan Area (PA) - ERC20 with Gitcoin Passport (EAS) gated minting.
  - Token name: "Peykan Area"
  - Symbol: "PA"
  - Only addresses with a valid Gitcoin Passport attestation encoding score >= 20 may mint.
  - Constructor parameters allow specifying EAS contract address and the Passport schemaId.

  IMPORTANT:
  - The exact encoding of the Passport attestation's "data" must match the decoding below.
    Adjust `extractScoreFromAttestationData` to match the schema used by Gitcoin on your target chain.
  - Using onchain EAS lookups can be gas-costly. Consider off-chain verification + a relayer if gas is a problem.
*/

import "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import "@openzeppelin/contracts/access/Ownable.sol";

/* Minimal EAS interface used here.
   We mirror the common EAS interface: getAttestation(uid) -> returns attestation struct fields.
   If the deployed EAS contract on your chain uses a slightly different interface, adjust accordingly.
*/
interface IEAS {
    struct Attestation {
        bytes32 uid;
        bytes32 schema;
        address attester;
        address recipient;
        uint64 time;
        uint64 expirationTime;
        bool revocable;
        bytes data;
        bytes32 refUID;
    }

    function getAttestation(bytes32 uid) external view returns (Attestation memory);
}

contract PeykanArea is ERC20, Ownable {
    IEAS public eas;
    bytes32 public passportSchema; // schema id used for Gitcoin Passport onchain stamp
    uint256 public constant REQUIRED_SCORE = 20;

    // optional: allow each address to mint once, or you can change logic
    mapping(address => bool) public minted;

    event MintedByPassport(address indexed to, uint256 amount, bytes32 attestationUid);

    constructor(
        address _easAddress,
        bytes32 _passportSchema,
        uint256 initialSupply // optional pre-mint to owner
    ) ERC20("Peykan Area", "PA") {
        require(_easAddress != address(0), "EAS address zero");
        eas = IEAS(_easAddress);
        passportSchema = _passportSchema;
        if (initialSupply > 0) {
            _mint(msg.sender, initialSupply);
        }
    }

    /// @notice Mint tokens if the caller has a Gitcoin Passport attestation with score >= 20.
    /// @param amount how many PA tokens to mint for the caller
    /// @param attestationUid the UID of the EAS attestation that proves Passport score
    function mint(uint256 amount, bytes32 attestationUid) external {
        require(amount > 0, "amount zero");
        require(!minted[msg.sender], "already minted"); // optional single-mint rule

        // fetch attestation from EAS
        IEAS.Attestation memory at = eas.getAttestation(attestationUid);

        // basic checks
        require(at.uid == attestationUid, "attestation UID mismatch");
        require(at.schema == passportSchema, "attestation schema mismatch");
        require(at.recipient == msg.sender, "attestation not for caller");
        require(at.attester != address(0), "invalid attester");
        // optional: check expirationTime if schema uses it
        if (at.expirationTime != 0) {
            require(block.timestamp <= at.expirationTime, "attestation expired");
        }

        // decode the score from attestation.data
        uint256 score = extractScoreFromAttestationData(at.data);
        require(score >= REQUIRED_SCORE, "passport score below required");

        // optional: check revocation or other fields if needed (not shown)

        // mint
        minted[msg.sender] = true;
        _mint(msg.sender, amount);

        emit MintedByPassport(msg.sender, amount, attestationUid);
    }

    /// @dev Decode attestation.data to extract the Passport score.
    /// IMPORTANT: This decoding MUST match how Gitcoin encodes the score in their EAS schema.
    /// Many schemas store a uint256 score as the first 32 bytes; if Gitcoin encodes differently,
    /// change this function accordingly.
    function extractScoreFromAttestationData(bytes memory data) internal pure returns (uint256) {
        // Conservative default: assume attestation.data == abi.encode(uint256 score)
        // i.e., first 32 bytes = uint256 score
        if (data.length >= 32) {
            uint256 score;
            assembly {
                score := mload(add(data, 32))
            }
            return score;
        }
        return 0;
    }

    // Owner helpers to update EAS address or schema if Gitcoin / EAS deploys on different addresses
    function setEAS(address _easAddress) external onlyOwner {
        require(_easAddress != address(0), "zero");
        eas = IEAS(_easAddress);
    }

    function setPassportSchema(bytes32 _schema) external onlyOwner {
        passportSchema = _schema;
    }
}
