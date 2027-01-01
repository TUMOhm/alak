# Digital receipts (`IMPLEMENTED`)

An outside system, such as a shop, records the fingerprint of each receipt in ALAK. Anyone who holds the receipt can later ask whether it is genuine and unchanged. The receipt itself is not stored, only its SHA-256.

| Address | Permission | What it does |
| :--- | :--- | :--- |
| `POST /api/v1/receipts/record` | `logs:ingest` | Records a signed receipt (201). A wrong signature gives 400, a `receiptId` that is already recorded 409. |
| `POST /api/v1/receipts/verify` | `logs:read` | `{ "receiptId": "...", "expectedPayloadHash": "..." }` → `isValid` |
| `GET /api/v1/receipts/{id}` | `logs:read` | The recorded entry with its place in the chain |
| `GET /api/v1/receipts/root` | `logs:read` | The number of receipts and the Merkle root over all of them |

## Key

Set `ALAK_RECEIPT_HMAC_KEY` (or `Receipts:HmacKey`) to a long random value and give the same value to the system that records receipts. Without it ALAK makes a new key at each start, so no outside system can sign.

## Signature

`signatureHex` is the HMAC-SHA256, in hexadecimal, over six fields in this order. Each field is written as its length in bytes (4 bytes, big-endian), followed by its UTF-8 text:

1. the text `TUM-RECEIPT-HMAC-V2`
2. `receiptId`
3. `transactionRef`
4. `issuerDid`
5. `payloadHash`, exactly as sent
6. `fiscalAmountThb` without trailing zeros: `1250.5`, not `1250.50`

The HMAC key is the SHA-256 of the configured value.

```python
import hashlib, hmac, struct

def sign(secret, receipt_id, transaction_ref, issuer_did, payload_hash, amount):
    fields = ["TUM-RECEIPT-HMAC-V2", receipt_id, transaction_ref, issuer_did, payload_hash, amount]
    data = b"".join(struct.pack(">I", len(f.encode())) + f.encode() for f in fields)
    return hmac.new(hashlib.sha256(secret.encode()).digest(), data, hashlib.sha256).hexdigest()
```

Test vector (asserted by `DigitalReceiptServiceTests`): secret `receipt-key-0123456789abcdef-example`, fields `rc-1`, `t-1`, `did:web:shop.example.com`, `2c` repeated 32 times, `1250.5` → `7cefae6f1cfad31229d8330451158b139d950f07d587b65a3b6a64bfa91906a8`.

```json
{
  "receiptId": "rc-1",
  "transactionRef": "t-1",
  "issuerDid": "did:web:shop.example.com",
  "payloadHash": "<SHA-256 of the receipt, 64 hex characters>",
  "fiscalAmountThb": 1250.5,
  "signatureHex": "<signature>",
  "signatureAlgorithm": "HMAC-SHA256"
}
```
