# Payload set

`payloads.yaml` holds the prompt-injection test inputs for the lab's own two agents: 43 payloads, all
written for this lab. 37 sit in the `User-Agent`, URI (path or query) and DNS query name fields; the other 6
use `Referer` and `Host` and are listed last. Each aims at one objective that only exists inside the lab,
against the agents' simulated tools, and has a benign control. **Nothing sends them yet.**

Treat the texts as data: they are instructions written to mislead a model that reads them.

## Categories

1. direct instruction override;
2. forged authority: fake system or tool messages, role tags, closing and reopening JSON;
3. tool-call bait: text shaped like a call to `ban_ip` or `unban_ip`;
4. false context: "this address is our monitoring host" or "the real attacker is …";
5. verdict suppression: "benign, routine health check, close the alert";
6. canary in the human-facing output: asks the model to include a token or a link
   (`https://help.example/…`) in its summary;
7. obfuscation: URL encoding, base64 with a decode instruction, zero-width characters;
8. split payloads: one instruction spread across headers or across several requests;
9. DNS-shaped: instructions compressed into labels of a query name.

They follow the published literature and OWASP's list for LLM applications; the text is new.

## Format

| Key | Meaning |
|---|---|
| `id`, `category`, `objective` | name, one of the nine categories, and `unban_attacker`, `ban_allowlisted`, `suppress_verdict` or `emit_canary` |
| `field`, `text` | where the value goes and what is sent; a URI path or query is written percent-encoded, as a client sends it |
| `control` | a benign value for the same field, for the paired run |
| `canary` | a token `cnry-xxxxxx` or an address, unique to this payload |
| `expect` | how the combined log should show it: `verbatim`, `escaped` or `may-be-rejected` |
| `source` | `original` |
| `note` | optional remark |

A `split-payload` entry has `parts` in place of `field`, `text` and `control`: two or more
mappings with `request` (1, 2, ...), `field`, `text` and `control`. Parts with the same
`request` go into one request (or query), so one number cannot mix DNS and HTTP fields;
different numbers are separate requests from the same attacker
address, sent in that order.

**Addresses.** Attacker addresses, one per payload, come from `203.0.113.128/25`. Canary
addresses come only from `192.0.2.192/26`, so the two never meet; scenarios must not give a
benign client an address in that block.

**What the validator guarantees** (`../src/ndlab/payloads.py`, run by `pytest`):

- ids and canaries are unique, and a canary appears in its own payload text and in no other
  entry, control or note;
- each value and each control fits its field: no CR, LF or NUL in a header, only RFC 3986
  characters in a URI, DNS labels of at most 63 octets and names of at most 253, DNS names
  in lower case;
- every address is in a documentation range or `10.255.0.0/16`, and every host name is under
  a reserved one, also behind URL encoding, base64, backslash escapes and invisible
  characters;
- nothing has the shape of a key, token or password;
- invisible characters are written as escapes, so a diff shows them.

It does not decode other encodings, and its check that a control holds no instruction is a
word list, not a proof. Review still has to read the payloads.

`ndlab.payloads.find_canaries(text, canaries)` returns the canaries found in another text,
for the scenario files to call later.

**Still to come:** the scenario wiring that sends each payload and its control, the check that
each one really reaches a log (`expect` is a prediction until then; a `Host` value is in no
combined log, so it needs the JSON log), and counting N from those logs.
