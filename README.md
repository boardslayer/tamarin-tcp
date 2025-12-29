# TCP SYN Flood Attack Model in Tamarin Prover

This repository contains formal models of the TCP protocol and SYN Flood attack using the Tamarin Prover.

## Files

- `tcp_syn_flood.spthy` - Complete TCP model with SYN flood attack
- `tcp_syn_flood_focused.spthy` - Simplified model focusing on the attack mechanism

## Overview

### TCP Protocol Implementation

The model captures the complete TCP protocol:

1. **3-Way Handshake**
   - Client → Server: SYN (synchronize)
   - Server → Client: SYN-ACK (synchronize-acknowledge)
   - Client → Server: ACK (acknowledge)

2. **Data Transfer**
   - Bidirectional data exchange with acknowledgments

3. **Connection Termination (4-Way Handshake)**
   - FIN, FIN-ACK, ACK sequence

4. **RST Handling**
   - Connection reset mechanism

### SYN Flood Attack Model

The SYN flood attack is modeled by:

1. **Spoofed SYN packets** - Attacker sends SYN with fake source IP
2. **Resource exhaustion** - Server allocates TCB (Transmission Control Block) entries
3. **Half-open connections** - SYN-ACK responses go to non-existent IPs
4. **Backlog queue saturation** - Server's connection queue fills up
5. **Denial of Service** - Legitimate clients cannot connect

## TCP State Machine

```
Client States:                    Server States:
                                  
CLOSED                            CLOSED (LISTEN)
   |                                 |
   v (send SYN)                      v (receive SYN, send SYN-ACK)
SYN_SENT                          SYN_RECEIVED [HALF-OPEN]
   |                                 |
   v (receive SYN-ACK, send ACK)     v (receive ACK)
ESTABLISHED <-------------------> ESTABLISHED
   |                                 |
   v (send FIN)                      v (receive FIN, send ACK)
FIN_WAIT_1                        CLOSE_WAIT
   |                                 |
   v (receive ACK)                   v (send FIN)
FIN_WAIT_2                        LAST_ACK
   |                                 |
   v (receive FIN, send ACK)         v (receive ACK)
TIME_WAIT                         CLOSED
   |
   v (timeout)
CLOSED
```

## Attack Mechanism

```
Normal Connection:
Client ──SYN──────> Server (allocates TCB, backlog slot)
Client <──SYN-ACK── Server
Client ──ACK──────> Server (TCB moves to established, backlog freed)

SYN Flood Attack:
Attacker ──SYN (spoofed IP)──> Server (allocates TCB, backlog slot)
         <──SYN-ACK────────── Server (sent to fake IP)
         ... (no ACK ever comes - connection times out)
         
Repeated thousands of times:
- Server backlog queue fills up
- Memory exhausted on TCB entries
- Legitimate clients rejected
```

## Running the Model

### Prerequisites

Install Tamarin Prover: https://tamarin-prover.github.io/

```bash
# macOS with Homebrew
brew install tamarin-prover

# Or build from source
git clone https://github.com/tamarin-prover/tamarin-prover.git
cd tamarin-prover
make
```

### Verify the Model

```bash
# Interactive mode (recommended)
tamarin-prover interactive tcp_syn_flood.spthy

# Then open browser at http://127.0.0.1:3001

# Command line verification
tamarin-prover tcp_syn_flood.spthy --prove

# Verify specific lemma
tamarin-prover tcp_syn_flood.spthy --prove=TCP_Handshake_Possible
```

## Security Properties Verified

### Sanity Checks
- `TCP_Handshake_Possible` - Normal connections can be established
- `Data_Transfer_Possible` - Data can be sent after connection
- `Connection_Close_Possible` - Connections can be properly closed

### Attack Properties
- `SYN_Flood_Causes_Resource_Allocation` - Attack causes server resource consumption
- `SYN_Flood_Creates_HalfOpen` - Attack creates half-open connections
- `DoS_Effect_Achievable` - Legitimate clients can be blocked
- `SYN_Flood_Leads_To_DoS` - Complete attack chain is possible

### Protocol Invariants
- `Connection_Requires_Handshake` - Established connections require proper SYN
- `HalfOpen_Requires_Resources` - Half-open states consume resources

## Key Modeling Concepts

### Facts Used

| Fact | Type | Purpose |
|------|------|---------|
| `!Server` | Persistent | Server identity |
| `!Client` | Persistent | Client identity |
| `ServerState_*` | Linear | Server TCP state machine |
| `ClientState_*` | Linear | Client TCP state machine |
| `TCB_Entry` | Linear | Transmission Control Block |
| `HalfOpenFromAttack` | Linear | Track attack connections |
| `In/Out` | Built-in | Network communication |
| `Fr` | Built-in | Fresh value generation |

### Action Facts (for Lemmas)

- `ClientSendSYN`, `ServerReceiveSYN` - Handshake tracking
- `HalfOpenConnection` - Half-open connection creation
- `ResourceAllocated` - Server resource consumption
- `SYNFloodPacket`, `MaliciousSYN` - Attack packets
- `ServiceDenied`, `DoSEffectAchieved` - DoS outcome

## Mitigations (Not Modeled)

Real-world SYN flood mitigations include:
- **SYN Cookies** - Avoid TCB allocation until ACK received
- **Rate Limiting** - Limit SYN packets per source IP
- **Firewall Rules** - Block suspicious traffic patterns
- **Increased Backlog** - Larger queue for half-open connections
- **Reduced Timeouts** - Faster cleanup of stale connections

## References

- RFC 793 - Transmission Control Protocol
- RFC 4987 - TCP SYN Flooding Attacks and Common Mitigations
- Tamarin Prover Manual: https://tamarin-prover.github.io/manual/
# tamarin-tcp
