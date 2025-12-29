# TCP SYN Flood Attack Model - Teaching Tutorial

This tutorial explains how the Tamarin model captures TCP behavior and the SYN Flood attack mechanism. It's designed for teaching the concepts to others.

---

## Table of Contents

1. [Understanding the Problem](#1-understanding-the-problem)
2. [Modeling TCP State Machines](#2-modeling-tcp-state-machines)
3. [The 3-Way Handshake in Tamarin](#3-the-3-way-handshake-in-tamarin)
4. [Resource Allocation - The Key Vulnerability](#4-resource-allocation---the-key-vulnerability)
5. [Modeling the SYN Flood Attack](#5-modeling-the-syn-flood-attack)
6. [Proving Security Properties](#6-proving-security-properties)
7. [Teaching Exercises](#7-teaching-exercises)

---

## 1. Understanding the Problem

### What is a SYN Flood Attack?

TCP requires a **3-way handshake** to establish connections:

```
Client                          Server
   |                               |
   |-------- SYN (seq=x) --------->|  Server allocates memory (TCB)
   |                               |  Server adds to backlog queue
   |<----- SYN-ACK (seq=y,ack=x+1)-|  
   |                               |
   |-------- ACK (ack=y+1) ------->|  Connection established
   |                               |  Entry moves from backlog to established
```

**The vulnerability**: The server allocates resources (TCB - Transmission Control Block) at step 1, *before* the client proves it's legitimate.

**The attack**: Send thousands of SYN packets with **spoofed source IPs**. The server:

1. Allocates TCB memory for each SYN
2. Sends SYN-ACK to the fake IP (which never responds)
3. Waits for ACK that never comes (timeout ~75 seconds)
4. Eventually exhausts backlog queue → legitimate clients rejected

---

## 2. Modeling TCP State Machines

### Design Decision: State as Facts

In Tamarin, we model TCP states using **linear facts**. Each fact represents a connection in a specific state:

```tamarin
// Client states
ClientState_SYN_SENT(...)      // Waiting for SYN-ACK
ClientState_ESTABLISHED(...)    // Connection active
ClientState_FIN_WAIT_1(...)     // Initiated close
ClientState_FIN_WAIT_2(...)     // Received ACK for FIN
ClientState_TIME_WAIT(...)      // Waiting before full close
ClientState_CLOSED(...)         // Connection terminated

// Server states
ServerState_SYN_RECEIVED(...)   // Half-open (CRITICAL for attack)
ServerState_ESTABLISHED(...)    // Connection active
ServerState_CLOSE_WAIT(...)     // Client wants to close
ServerState_LAST_ACK(...)       // Waiting for final ACK
ServerState_CLOSED(...)         // Connection terminated
```

### Why Linear Facts?

Linear facts are **consumed** when used. This models:

- A connection can only be in **one state at a time**
- State transitions are **irreversible** (you can't go back without new rules)
- Resources are **finite** (each TCB exists once)

```tamarin
// This rule CONSUMES SYN_RECEIVED and PRODUCES ESTABLISHED
rule TCP_Server_Receive_ACK_Established:
    [ ServerState_SYN_RECEIVED(...), TCB_Entry(...) ]  // Consumed
    -->
    [ ServerState_ESTABLISHED(...), TCB_Entry(...) ]   // Produced
```

### Persistent Facts for Identity

Server and client identities don't change, so we use **persistent facts** (`!`):

```tamarin
rule Server_Init:
    [ Fr(~server_id) ]
  -->
    [ !Server($ServerIP, $Port, ~server_id) ]  // Persistent: can be used unlimited times
```

---

## 3. The 3-Way Handshake in Tamarin

### Step 1: Client Sends SYN

```tamarin
rule TCP_Client_Send_SYN:
    let
        syn_packet = <$ClientIP, ~src_port, $ServerIP, $dst_port, ~isn, 'zero', 'SYN', 'null'>
    in
    [ !Client($ClientIP, client_id)           // Client exists (persistent)
    , !Server($ServerIP, $dst_port, server_id) // Server exists (persistent)
    , Fr(~src_port)                            // Fresh ephemeral port
    , Fr(~isn)                                 // Fresh Initial Sequence Number
    , Fr(~conn_id)                             // Unique connection identifier
    ]
  --[ ClientSendSYN($ClientIP, $ServerIP, ~isn, ~conn_id) ]->
    [ Out(syn_packet)                          // Send to network (adversary sees this)
    , ClientState_SYN_SENT($ClientIP, ~src_port, $ServerIP, $dst_port, ~isn, ~conn_id)
    ]
```

**Key points:**

- `Fr(~isn)` generates a fresh sequence number (security: prevents prediction)
- `Out(...)` puts the packet on the network (Dolev-Yao adversary can intercept)
- `ClientState_SYN_SENT` records that we're waiting for SYN-ACK

### Step 2: Server Receives SYN, Allocates Resources, Sends SYN-ACK

```tamarin
rule TCP_Server_Receive_SYN_Send_SYNACK:
    let 
        syn_packet = <client_ip, client_port, $ServerIP, $Port, client_isn, 'zero', 'SYN', 'null'>
        synack_packet = <$ServerIP, $Port, client_ip, client_port, ~server_isn, ack_for(client_isn), 'SYN_ACK', 'null'>
    in
    [ In(syn_packet)                           // Receive from network
    , !Server($ServerIP, $Port, server_id)     // Server exists
    , Fr(~server_isn)                          // Server's sequence number
    , Fr(~tcb_id)                              // TCB identifier
    ]
  --[ ServerReceiveSYN($ServerIP, client_ip, client_isn)
    , HalfOpenConnection($ServerIP, client_ip, ~tcb_id)   // ← HALF-OPEN CREATED
    , ResourceAllocated($ServerIP, ~tcb_id)               // ← RESOURCES USED
    ]->
    [ Out(synack_packet)
    , ServerState_SYN_RECEIVED($ServerIP, $Port, client_ip, client_port, client_isn, ~server_isn, ~tcb_id)
    , TCB_Entry($ServerIP, ~tcb_id, client_ip, client_port, 'SYN_RECEIVED')  // ← TCB ALLOCATED
    ]
```

**This is where the vulnerability lies!**

- `TCB_Entry` is created **before** we know the client is legitimate
- `ResourceAllocated` action fact records that server memory is consumed
- The `HalfOpenConnection` fact marks this as a connection that hasn't completed

### Step 3: Client Sends ACK, Server Establishes

```tamarin
rule TCP_Server_Receive_ACK_Established:
    [ In(ack_packet)
    , ServerState_SYN_RECEIVED($ServerIP, $Port, client_ip, client_port, client_isn, server_isn, tcb_id)
    , TCB_Entry($ServerIP, tcb_id, client_ip, client_port, 'SYN_RECEIVED')
    ]
  --[ ServerConnectionEstablished($ServerIP, client_ip, tcb_id)
    , HalfOpenConnectionCompleted($ServerIP, tcb_id)      // ← NO LONGER HALF-OPEN
    ]->
    [ ServerState_ESTABLISHED(...)
    , TCB_Entry($ServerIP, tcb_id, client_ip, client_port, 'ESTABLISHED')
    ]
```

**Key point:** The `ServerState_SYN_RECEIVED` and `TCB_Entry` are **consumed** and replaced with `ESTABLISHED` versions. The half-open connection is now complete.

---

## 4. Resource Allocation - The Key Vulnerability

### Modeling TCB (Transmission Control Block)

The TCB is the data structure servers maintain for each connection. It contains:

- Source/destination IP and port
- Sequence numbers
- Connection state
- Timers

We model this as a fact:

```tamarin
TCB_Entry($ServerIP, tcb_id, client_ip, client_port, state)
```

**Critical insight:** Creating `TCB_Entry` represents memory allocation. In the real world:

- Each TCB uses ~280 bytes of kernel memory
- Backlog queue has limited slots (default: 128-1024)
- Half-open connections stay in backlog until ACK or timeout (~75 seconds)

### The Attack Surface

```tamarin
// This rule creates TCB_Entry on ANY incoming SYN
// Server cannot distinguish legitimate from spoofed SYN
rule TCP_Server_Receive_SYN_Send_SYNACK:
    [ In(<spoofed_ip, spoofed_port, $ServerIP, $Port, fake_isn, 'zero', 'SYN', 'null'>)
    , ...
    , Fr(~tcb_id)
    ]
    -->
    [ TCB_Entry($ServerIP, ~tcb_id, spoofed_ip, spoofed_port, 'SYN_RECEIVED')  // ALLOCATED!
    , ...
    ]
```

The server **must** allocate resources because:

1. It doesn't know if the SYN is legitimate
2. It needs to remember the client's ISN to validate the ACK
3. TCP requires state to be maintained

---

## 5. Modeling the SYN Flood Attack

### Attacker Sends Spoofed SYN

```tamarin
rule Attacker_Send_Spoofed_SYN:
    let 
        spoofed_syn = <~spoofed_ip, ~spoofed_port, $ServerIP, $Port, ~fake_isn, 'zero', 'SYN', 'null'>
    in
    [ !Server($ServerIP, $Port, server_id)
    , Fr(~spoofed_ip)       // ← FAKE source IP
    , Fr(~spoofed_port)     // ← FAKE source port
    , Fr(~fake_isn)
    , Fr(~attack_id)
    ]
  --[ AttackerSendSpoofedSYN($ServerIP, ~spoofed_ip, ~attack_id)
    , SYNFloodPacket($ServerIP, ~attack_id)
    ]->
    [ Out(spoofed_syn)      // ← Packet goes to network
    , AttackInProgress($ServerIP, ~attack_id)
    ]
```

**Key modeling decisions:**

1. `Fr(~spoofed_ip)` - Each attack packet has a **different** fake IP
2. No `ClientState_*` fact - Attacker **never** intends to complete handshake
3. `Out(...)` - Uses Dolev-Yao network (attacker controls the wire)

### Server Processes Attack SYN (Victim Behavior)

We create a separate rule to track attack-related half-opens:

```tamarin
rule TCP_Server_Receive_Spoofed_SYN:
    [ In(<spoofed_ip, spoofed_port, $ServerIP, $Port, fake_isn, 'zero', 'SYN', 'null'>)
    , !Server($ServerIP, $Port, server_id)
    , Fr(~server_isn)
    , Fr(~tcb_id)
    ]
  --[ VictimResourceAllocation($ServerIP, ~tcb_id)           // ← RESOURCES CONSUMED
    , HalfOpenConnectionFromAttack($ServerIP, ~tcb_id)       // ← ATTACK MARKER
    ]->
    [ Out(<$ServerIP, $Port, spoofed_ip, spoofed_port, ~server_isn, ack_for(fake_isn), 'SYN_ACK', 'null'>)
    , ServerState_SYN_RECEIVED(...)
    , TCB_Entry($ServerIP, ~tcb_id, spoofed_ip, spoofed_port, 'SYN_RECEIVED')
    , HalfOpenFromAttack($ServerIP, ~tcb_id)                 // ← MARKS THIS TCB AS ATTACK-RELATED
    ]
```

**Why the SYN-ACK goes nowhere:**

- `Out(<$ServerIP, ..., spoofed_ip, ...>)` sends SYN-ACK to the **spoofed IP**
- That IP either doesn't exist or didn't send the SYN
- Either way, no ACK comes back

### Modeling the Denial of Service Effect

```tamarin
rule Legitimate_Client_Connection_Rejected:
    [ !Client($ClientIP, client_id)
    , !Server($ServerIP, $Port, server_id)
    , Fr(~src_port)
    , Fr(~isn)
    , HalfOpenFromAttack($ServerIP, tcb_id)    // ← ATTACK HAS CONSUMED RESOURCES
    ]
  --[ ServiceDenied($ClientIP, $ServerIP)       // ← DoS EFFECT
    , DoSEffectAchieved($ServerIP)
    ]->
    [ Out(<$ClientIP, ~src_port, $ServerIP, $Port, ~isn, 'zero', 'SYN', 'null'>)
    , ClientConnectionFailed($ClientIP, $ServerIP)
    , HalfOpenFromAttack($ServerIP, tcb_id)    // ← ATTACK STATE PERSISTS
    ]
```

**Modeling abstraction:** We don't model "backlog full" numerically. Instead:

- `HalfOpenFromAttack` existing = server under attack
- Legitimate client connecting while attack state exists = service denied

This is a **sound abstraction** because:

- If attack can create ONE half-open, it can create thousands
- The existence of attack state implies potential for backlog exhaustion

---

## 6. Proving Security Properties

### Sanity Lemmas (Protocol Works Normally)

First, verify TCP works without attacks:

```tamarin
lemma TCP_Handshake_Possible:
  exists-trace
    "Ex client server conn_id tcb_id #i #j.
      ClientConnectionEstablished(client, server, conn_id) @ #i &
      ServerConnectionEstablished(server, client, tcb_id) @ #j"
```

**What this proves:** There exists a trace where both client and server reach ESTABLISHED state. This is a **sanity check** - if this fails, our TCP model is broken.

### Attack Lemmas

```tamarin
// Attack causes resource consumption
lemma SYN_Flood_Causes_Resource_Allocation:
  exists-trace
    "Ex server tcb_id #i. VictimResourceAllocation(server, tcb_id) @ #i"
```

**What this proves:** An attacker CAN cause the server to allocate resources.

```tamarin
// Attack leads to denial of service
lemma SYN_Flood_Leads_To_DoS:
  exists-trace
    "Ex server attack_id client #i #j.
      SYNFloodPacket(server, attack_id) @ #i &
      ServiceDenied(client, server) @ #j &
      #i < #j"
```

**What this proves:** There's a causal chain from attack → denial of service:

1. Attack packet sent at time `#i`
2. Service denied at time `#j`
3. `#i < #j` ensures proper ordering

### Invariant Lemmas

```tamarin
lemma Connection_Requires_Handshake:
  all-traces
    "All client server conn_id #i.
      ClientConnectionEstablished(client, server, conn_id) @ #i
      ==> Ex isn #j. ClientSendSYN(client, server, isn, conn_id) @ #j & #j < #i"
```

**What this proves:** In ALL traces, if a connection is established, it was preceded by a SYN. This verifies our TCP model is correct.

```tamarin
lemma HalfOpen_Requires_Resources:
  all-traces
    "All server tcb_id #i.
      HalfOpenConnectionFromAttack(server, tcb_id) @ #i
      ==> Ex #j. VictimResourceAllocation(server, tcb_id) @ #j"
```

**What this proves:** Every attack-related half-open connection consumed resources. This confirms the vulnerability model.

---

## 7. Teaching Exercises

### Exercise 1: Trace the Attack

Run the interactive prover and find the attack trace:

```bash
tamarin-prover interactive tcp_syn_flood.spthy
```

Navigate to `SYN_Flood_Leads_To_DoS` and click "autoprove". Examine the trace graph.

**Questions:**

1. How many rules fire before `ServiceDenied`?
2. Which rule creates the `HalfOpenFromAttack` fact?
3. Why doesn't the SYN-ACK lead to a completed connection?

### Exercise 2: Add SYN Cookies Defense

SYN cookies avoid allocating TCB until ACK is received. Modify the model:

```tamarin
// Instead of allocating TCB on SYN, compute a cookie
rule TCP_Server_SYN_Cookie_Response:
    let 
        cookie = h(<$ServerIP, client_ip, client_port, ~timestamp>)
        synack = <$ServerIP, $Port, client_ip, client_port, cookie, ack_for(client_isn), 'SYN_ACK', 'null'>
    in
    [ In(<client_ip, client_port, $ServerIP, $Port, client_isn, 'zero', 'SYN', 'null'>)
    , !Server($ServerIP, $Port, server_id)
    , Fr(~timestamp)
    ]
    -->
    [ Out(synack) ]  // NO TCB_Entry created!

// Only allocate TCB when ACK contains valid cookie
rule TCP_Server_Validate_Cookie:
    let 
        expected_cookie = h(<$ServerIP, client_ip, client_port, timestamp>)
    in
    [ In(<client_ip, client_port, $ServerIP, $Port, seq, expected_cookie, 'ACK', 'null'>)
    , !Server($ServerIP, $Port, server_id)
    , Fr(~tcb_id)
    ]
    -->
    [ TCB_Entry($ServerIP, ~tcb_id, client_ip, client_port, 'ESTABLISHED') ]
```

**Question:** Can you prove that SYN flood no longer causes resource allocation before the ACK?

### Exercise 3: Model Rate Limiting

Add a restriction that limits SYN processing rate:

```tamarin
// Track SYN processing times
rule TCP_Server_Receive_SYN_RateLimited:
    [ In(syn_packet)
    , !Server($ServerIP, $Port, server_id)
    , ...
    ]
  --[ SYN_Processed($ServerIP) ]->
    [ ... ]

// Restriction: Only N SYNs per time unit (abstract)
restriction rate_limit:
    "All server #i #j. 
      SYN_Processed(server) @ #i & SYN_Processed(server) @ #j 
      ==> #i = #j | /* some time constraint */"
```

### Exercise 4: Prove Attack Properties

Add and prove these lemmas:

```tamarin
// The attack can create arbitrarily many half-opens (if we don't stop it)
lemma Unbounded_HalfOpen:
  exists-trace
    "Ex server t1 t2 t3 #i #j #k.
      HalfOpenConnectionFromAttack(server, t1) @ #i &
      HalfOpenConnectionFromAttack(server, t2) @ #j &
      HalfOpenConnectionFromAttack(server, t3) @ #k &
      not(t1 = t2) & not(t2 = t3) & not(t1 = t3)"

// Attack connections never complete
lemma Attack_Never_Completes:
  all-traces
    "All server tcb_id #i.
      HalfOpenConnectionFromAttack(server, tcb_id) @ #i
      ==> not(Ex #j. HalfOpenConnectionCompleted(server, tcb_id) @ #j)"
```

---

## Summary: Key Takeaways for Teaching

1. **TCP's vulnerability is architectural**: The protocol requires state allocation before authentication

2. **Tamarin models state machines as facts**: Linear facts naturally capture "one state at a time"

3. **Attack modeling uses fresh values**: `Fr(~spoofed_ip)` models unlimited unique spoofed addresses

4. **Denial of service is existential**: We prove a trace exists where legitimate users are denied

5. **Invariants validate the model**: `all-traces` lemmas ensure our TCP model is correct

6. **Defenses can be modeled and verified**: SYN cookies, rate limiting can be added and proven effective

---

## Running the Proofs

```bash
# Verify all lemmas
tamarin-prover tcp_syn_flood.spthy --prove

# Interactive exploration
tamarin-prover interactive tcp_syn_flood.spthy
# Then open http://127.0.0.1:3001

# Prove specific lemma
tamarin-prover tcp_syn_flood.spthy --prove=SYN_Flood_Leads_To_DoS
```

Expected output:

```
TCP_Handshake_Possible (exists-trace): verified
Data_Transfer_Possible (exists-trace): verified
Connection_Close_Possible (exists-trace): verified
SYN_Flood_Causes_Resource_Allocation (exists-trace): verified
SYN_Flood_Creates_HalfOpen (exists-trace): verified
DoS_Effect_Achievable (exists-trace): verified
SYN_Flood_Leads_To_DoS (exists-trace): verified
Connection_Requires_Handshake (all-traces): verified
HalfOpen_Requires_Resources (all-traces): verified
Multiple_HalfOpen_Connections (exists-trace): verified
Spoofed_SYN_Wastes_Resources (exists-trace): verified
Attack_Connections_Can_Timeout (exists-trace): verified
```
