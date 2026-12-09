# Key Rotation Procedure (hybrid ML-KEM-768 + X25519)

## Current state
- `priv.pem` — hybrid private key (`cairn-pq-v1`: X25519 secret + ML-KEM-768
  decapsulation key), permissions 0600, ignored as `*.pem`
- `pub.pem` — hybrid public key (safe to distribute)
- `priv.pem.bak` — backup of the previous private key (created on rotation)
- Legacy `age1...` / `AGE-SECRET-KEY-...` keys are still accepted for archives
  created with them; they cannot be converted in place (see below).

## How to rotate the key

### 1. Generate a new key pair
```bash
cargo build --release -p cairn-keys
mkdir /tmp/newkeys && cd /tmp/newkeys
/path/to/target/release/gen_keys     # writes priv.pem + pub.pem (cairn-pq-v1)
```

### 2. Back up the old private key (ALWAYS do this first)
```bash
cp priv.pem priv.pem.bak
chmod 600 priv.pem.bak
```

### 3. Replace the key files
```bash
# gen_keys refuses to overwrite (O_CREAT|O_EXCL), so move the fresh pair in:
mv /tmp/newkeys/priv.pem ./priv.pem
mv /tmp/newkeys/pub.pem  ./pub.pem
chmod 600 priv.pem
```

### 4. Verify access works
```bash
# Test mount/backup/verify with the new key pair before deleting anything.
```

## If the private key is compromised
1. **Immediately** revoke trust in the old public key on all backup hosts.
2. Generate a new key pair (step 1 above).
3. **All existing encrypted data becomes unreadable** — the archive is bound to its
   recipient; you must re-encrypt from scratch:
   - `init` a new archive with the new public key.
   - Re-backup all data.
   - The old archive is inaccessible without the compromised private key.
4. Delete `priv.pem.bak` and other copies of the compromised key only after
   confirming the new key works for a full backup/restore cycle.

## Important notes
- **Do NOT delete `priv.pem.bak` until the new key is verified.**
- Rotating KEY FILES does not re-encrypt an existing archive: a new keypair means a
  new archive + re-backup. (Hybrid keys cannot be mixed into an age-bound archive.)
- Keep `priv.pem` on a trusted machine only; never on backup hosts.
- `pub.pem` is safe to distribute to write-only hosts.
- `gen_keys split <secret_file> <M> <N>` / `gen_keys combine` work on the private-key
  FILE bytes (any format), for Shamir-splitting the master secret.
