# Node messages

Nodes send each other protocol messages over `/msg`. This doc lists what that
channel guarantees to the code that receives the messages, and which of those
guarantees hold today. It describes the implementation in `protocol/message/`
(`outbox.rs`, `crypto.rs`, `inbox.rs`, `sub.rs`) and the `/msg` handler in
`web/mod.rs`.

**TL;DR.** A node batches its messages per peer, signs each batch and
encrypts it to the peer. The receiver checks the signer against its contract
view, drops repeated batches, and routes each message to the consumer and
instance it names. Delivery is best effort: consumers recover from loss by
their own timeouts.

The other peer endpoints have their own docs: `/sync` in
[state-sync.md](state-sync.md), `/status` in [mesh.md](mesh.md). What posit
messages mean is in [posit-state-machine.md](posit-state-machine.md).

## 1. The path of a message today

```mermaid
flowchart LR
    subgraph sender[Sending node]
        C["protocol code: posits, generation,<br>key generation, resharing"] -->|MessageChannel::send| O[outbox]
    end
    subgraph receiver[Receiving node]
        M["/msg handler"] --> I[inbox]
        I -->|Posit| P[posit channel per protocol]
        I -->|Triple, Presignature, Signature| S[stream per instance]
        I -->|Generating, Resharing, Ready| K[one channel each]
        P --> CP[posit layer]
        S --> CG[generation instance]
        K --> CK[key generation, resharing]
    end
    O -->|batch per peer, signed, encrypted, HTTP POST| M
```

- **Outbox.** It collects messages per peer and sends them in batches of up to
  `MAX_OUTBOX_PAYLOAD_LIMIT`. The limit is a batching target by
  `Message::size()`: a larger message goes out alone. Each batch is signed
  with the sender's key, encrypted to the recipient's key
  (`SignedMessage::encrypt`) and posted in its own task. A failed post is
  retried until `Timeouts::message` after the task started. The recipients are
  the participants of the node's contract view: the candidates before key
  generation, the new participants during a resharing.
- **`/msg`.** The handler answers before it looks at the batch and passes each
  ciphertext to the inbox.
- **Inbox.** It waits for the node's first contract state, then decrypts each
  batch and checks it (`decrypt_with`, `verify_senders`), drops generation
  messages from another epoch and messages for recently finished instances
  (`filter`), and routes the rest.
- **Delivery.** Posit messages go to one channel per protocol, which the posit
  layer splits by id. Triple, presignature and signature messages go to a
  stream per instance, created by the first message or the first subscribe,
  whichever comes first; messages that arrive before the instance subscribes
  wait in it. Key generation, resharing and Ready each have one channel.

## 2. Properties

M1 to M5 serve the code that consumes the messages; M6 protects the receiving
node.

- **M1. Confidentiality.** Only the sender and the recipient learn a batch's
  content. *Holds.*
- **M2. Sender authenticity.** A node delivers a message only if a member of
  its committee view signed the batch holding it for this node, as a peer
  message, and the message names that member as its sender. *Holds partly:*
  the signature covers the payload, not the recipient or the kind of
  message.
- **M3. Routing.** A message reaches only the instance it names, from that
  instance's participants, in the current epoch. The instance is the protocol
  for a posit message, the `TripleId`, the `PresignatureId`, or the sign id
  and presignature id for a generation message. *Holds partly:* posit
  messages carry no epoch, so a node with a stale contract view can accept a
  run from another epoch. Key generation messages carry no instance id, so
  after `refresh` a message of the earlier run can reach the new one
  (section 4).
- **M4. No repeated batch.** A node delivers each batch at most once while it
  runs, and not at all once the batch is older than a bounded age. *Holds
  partly:* a node drops a repeated batch only while it is among the last
  `MAX_CACHE_SIZE` batches the node accepted since it started; past that
  window, or after a restart, a repeated batch is delivered again, and the
  receiver checks no send time. A batch that repeats earlier messages byte
  for byte is dropped as a repeat; Ready repeats on purpose and carries a
  nonce so its batches differ.
- **M5. Best-effort delivery.** Between correct nodes in a synchronous period,
  a message reaches the recipient while the sender still retries it, once
  each is in the other's contract view. Nothing is promised about order, or
  about how long the recipient takes to process it. *Holds partly:* `/msg`
  answers before it checks a batch, so a batch from a sender the receiver
  does not know yet is dropped and not sent again.
- **M6. Bounded receiver state.** What a node keeps for incoming messages is
  bounded per instance and per sender, and one sender filling its share
  affects no other sender. Each instance stream holds at most
  `MAX_MESSAGE_SUB_CHANNEL_SIZE` messages and drops the newest one when full;
  the posit channels hold up to `MAX_MESSAGE_POSIT_SUB_CHANNEL_SIZE`. *Holds
  partly:* each stream and channel is bounded, but the number of streams is
  not: if a START is lost, messages for that instance still create a stream,
  and it stays until restart, because only unsubscribing removes it. Senders
  share the streams and channels, so one sender can fill them for the others.
  `/msg` queues a batch before its sender is checked.

## 3. How the code enforces them today

- **M1.** `SignedMessage::encrypt` encrypts the signed batch with HPKE to the
  recipient's cipher key from the contract.
- **M2.** `decrypt_with` drops a batch whose signer is not in the participant
  map built from the contract state (during a resharing, the old and the new
  participants), or whose signature does not verify against that
  participant's key. `verify_senders` then drops every message that names
  another sender and, once the node knows its participant id, a batch this
  node signed. Tests: `test_inbox_drops_spoofed_and_self_sent_messages`,
  `test_encrypt_then_decrypt`.
- **M3.** The inbox drops a triple, presignature or signature message whose
  epoch is not the contract's: the running epoch, or the old one during a
  resharing. While the contract is initializing it skips this check. It
  routes the rest by message type and id. A message for an instance that
  unsubscribed recently is dropped: unsubscribing puts the id on a finished
  list of `MAX_CACHE_SIZE` entries. The triple, presignature and signature
  generators skip messages from senders outside their run
  (`recv_from_participants`). Tests: `test_inbox_receives_messages`,
  `test_inbox_filters_messages`, `test_inbox_drops_other_epoch_messages`,
  `test_unsubscribe_drops_late_messages_without_recreating_subscriber`,
  `recv_from_participants_skips_other_senders`.
- **M4.** The inbox remembers the signatures of the last `MAX_CACHE_SIZE`
  batches it accepted and drops a batch whose signature is among them. The
  signature is deterministic, so a byte-identical batch has the same one.
- **M5.** The outbox retries a failed post until `Timeouts::message`; the
  inbox keeps batches that arrive before the first contract state in its
  channel (`test_inbox_waits_for_first_contract_state`).
- **M6.** `Subscriber::try_send_lossy` drops a message when its instance
  stream is full and logs a warning.

## 4. What consumers rely on

Every consumer but key generation recovers from a lost message by its own
timeout and retries with fresh state ([protocol-properties.md D4](protocol-properties.md#6-design-invariants)).
None relies on order between batches for correctness: a posit START lists only
nodes that accepted the PROPOSE, a sign START that leaves a node out only makes
it drop its share, and cait-sith buffers messages by protocol step. Reordering
can cost the sign posit a round ([posit-state-machine.md](posit-state-machine.md)). All
consumers rely on M2 and M3, and on M5 to make progress; those whose messages
carry secret shares also rely on M1.

| Consumer | Messages | Relies on | Recovers from loss by |
| -- | -- | -- | -- |
| Triple and presignature posits | Posit | M2, M3, M5 | the posit's expiry; a missing vote leaves fewer accepts |
| Sign posit | Posit | M2, M3, M5 | `round_timeout` and the next round ([posit-state-machine.md](posit-state-machine.md)) |
| Triple, presignature and signature generation | Triple, Presignature, Signature | M1, M2, M3, M5 | `Timeouts::triple_generation`, `presignature_generation`, `signature_generation` |
| Resharing | Resharing, Ready | M1 to M5 | Ready repeats every `RESHARING_READY_BROADCAST_INTERVAL`; a stalled reshare goes back to readiness after `RESHARING_RUNNING_TIMEOUT_SECS` |
| Key generation | Generating | M1, M2, M3, M5 | nothing: each message is sent once and its channel drops messages when full, so a lost or dropped message stalls the run. Its messages carry no instance id, so after `refresh` a message of the earlier run can reach the new one |
