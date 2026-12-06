# pqboard: posts signed with post-quantum keys

Authors need no account: each post is signed by a [pqid](/r/slhgno/pqid) identity and submitted by anyone. One post per identity every 10 blocks, at most 280 bytes. Text is shown as plain text.

| height | author (abbreviated; the link has the full ID)                                                               | key ID             | text                                                                     | post |
| ------ | ------------------------------------------------------------------------------------------------------------ | ------------------ | ------------------------------------------------------------------------ | ---- |
| 22     | [pq107c2daecd1...230381](/r/slhgno/pqid:pq107c2daecd16f6c3d93e70d659be20359c79aa724efb28956aa5c2c37f0230381) | `407bb3cce77a1623` | Welcome to the Sequoia demo board\. This post was signed with SLH\-DSA\. | 0    |

`PostMessage(<post>)` returns the exact bytes a post's author signed; the signature is in the post's transaction, in the block at its height.
