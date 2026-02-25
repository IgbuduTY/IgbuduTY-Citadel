# Citadel - Hierarchical Role-Based Access Control Engine

## Overview

Citadel is a Clarity smart contract deployed on the Stacks blockchain that implements a hierarchical role-based access control (RBAC) system. It enables wardens to define and manage tiered permission structures, agents to request elevated clearance levels, and endorsers to validate role assignments through a structured review process.

Unlike simple binary permission models, Citadel introduces **tiered clearance levels** where each role assignment carries a numeric tier that determines the depth of resource access. This allows for fine-grained permission management suitable for complex organizational structures.

## Architecture

### Design Principles

Citadel was built around three core principles:

1. **Least Privilege by Default**: All agents start with zero clearance. Roles must be explicitly created and endorsed before access is granted.
2. **Warden Sovereignty**: Only the warden who created a role assignment can finalize or revoke it, preventing unauthorized permission escalation.
3. **Transparent Endorsement**: Every tier evaluation is recorded on-chain with the endorser's identity and block height, creating an immutable audit trail.

### System Actors

- **Wardens**: Senior principals who create role assignments with defined access scopes and clearance proofs. They have authority to finalize assignments early or revoke them if no endorsements have been received.
- **Endorsers**: Trusted evaluators who assess role assignments and submit tier-level ratings. The endorser with the highest tier becomes the senior endorser of record.
- **Central Command**: The protocol-level administrator with the sole ability to adjust administrative overhead rates. This role is set at deployment and cannot be transferred.

### Role Assignment Lifecycle

1. **Creation**: A warden calls `create-role-assignment` with a role title, access scope descriptor, clearance proof hash, review window duration, and minimum tier floor.
2. **Endorsement**: During the open review window, endorsers call `endorse-assignment` with their tier-level evaluation. Each new endorsement must exceed the current highest tier (or meet the tier floor if first).
3. **Finalization**: The warden can call `finalize-assignment` at any time during the review window to close endorsements early and lock the assignment at the current highest tier.
4. **Revocation**: If no endorsements have been submitted, the warden may call `revoke-role` to permanently disable the assignment.
5. **Expiry**: Once the review deadline block is reached, the assignment automatically transitions to a finalized state.

### Administrative Overhead

The contract includes a configurable administrative overhead rate expressed in basis points (1% = 100 bps). This fee can be used by integrating contracts to calculate processing costs. The overhead rate is capped at 10% (1000 bps) and can only be modified by central command.

## Contract Interface

### Read-Only Functions

| Function | Parameters | Returns | Description |
|----------|-----------|---------|-------------|
| `get-role-assignment` | `assignment-ref: uint` | `optional {...}` | Retrieves the full role assignment record including warden, title, scope, proof, deadlines, and endorsement state |
| `get-endorser-evaluation` | `assignment-ref: uint, endorser: principal` | `optional {...}` | Returns a specific endorser's tier-level evaluation and the block at which it was submitted |
| `assignment-exists` | `assignment-ref: uint` | `bool` | Simple existence check for a given assignment reference |
| `is-endorsements-open` | `assignment-ref: uint` | `bool` | Checks both the endorsements-open flag and whether the current block height is within the review window |
| `is-assignment-finalized` | `assignment-ref: uint` | `bool` | Returns true if the current block height has surpassed the review deadline |
| `get-next-assignment-ref` | none | `uint` | Returns the next available assignment reference number |
| `get-overhead-bps` | none | `uint` | Returns the current administrative overhead in basis points |
| `compute-overhead` | `amount: uint` | `uint` | Calculates the overhead fee for a given amount |

### Public Functions

| Function | Parameters | Description |
|----------|-----------|-------------|
| `create-role-assignment` | `role-title, access-scope, clearance-proof, review-window, tier-floor` | Creates a new role assignment with the caller as warden |
| `endorse-assignment` | `assignment-ref, tier-level` | Submits an endorsement with a tier-level evaluation |
| `finalize-assignment` | `assignment-ref` | Closes endorsements early (warden only) |
| `revoke-role` | `assignment-ref` | Disables an unendorsed assignment (warden only) |
| `configure-overhead` | `updated-bps` | Updates the administrative overhead rate (central command only) |

## Error Reference

| Code | Constant | Description |
|------|----------|-------------|
| u1100 | `err-clearance-denied` | Caller lacks sufficient clearance for the operation |
| u1101 | `err-role-already-exists` | Attempted to create a duplicate role |
| u1102 | `err-role-unknown` | Referenced assignment does not exist in the registry |
| u1103 | `err-assignment-finalized` | Assignment has already been finalized or expired |
| u1105 | `err-tier-mismatch` | Endorsement tier does not meet requirements |
| u1106 | `err-not-warden` | Caller is not the warden of the referenced assignment |
| u1109 | `err-review-period-elapsed` | Review window has expired |
| u1111 | `err-command-restricted` | Operation restricted to central command |
| u1112 | `err-role-locked` | Role assignment endorsements are already closed |
| u1113-u1115 | `err-blank-*` | Required string fields cannot be empty |

## Deployment

```bash
clarinet contract-deploy contracts/citadel-rbac.clar
```

## Integration Guide

Citadel is designed to be composed with other contracts. Integrating contracts can call `get-role-assignment` and `is-assignment-finalized` to gate access to protected resources based on the highest-tier endorsement a role has received.

```clarity
;; Example: gate a function behind a Citadel role check
(define-public (access-protected-resource (assignment-ref uint))
  (let ((role (unwrap! (contract-call? .citadel-rbac get-role-assignment assignment-ref) (err u999))))
    (asserts! (>= (get highest-tier role) u5) (err u998))
    (ok true)
  )
)
```

## Testing

```bash
clarinet test
```
