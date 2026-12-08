# Router host hardening

[Documentation](../README.md) | [Repository](../../README.md)

The router keeps tokens, grants, the audit log and the public key for quarantined content.
An attacker with full control of the router host can read or change all of them.
The measures on this page make that control more difficult to get.
They also limit what an exploit in the router process can do, and they make tampering visible.

Do these steps before you turn on the [public OAuth edge](public-edge.md).

## Container lockdown

The default `compose.yaml` runs the router with these limits:

| Setting | Effect |
| --- | --- |
| `read_only: true` | An exploit cannot change the application files or add programs. |
| `tmpfs: /tmp` | Temporary files stay in memory, with a limit of 64 MB. The mount does not let programs run from `/tmp`. |
| `cap_drop: ALL` | The process has no Linux capabilities. |
| `no-new-privileges:true` | A child process cannot get more privileges than the router. |
| `pids_limit` and `mem_limit` | A runaway process cannot use all the host resources. |

The router writes only to `/app/data` and `/tmp`.
The image runs as uid `10001`.
If you replace the `/app/data` volume with a bind mount, make sure that uid `10001` can write to it.

To change the limits, set these values in `.env` or in the shell that runs `docker compose`:

| Variable | Default |
| --- | --- |
| `MEMORY_ROUTER_MEM_LIMIT` | `2g` |
| `MEMORY_ROUTER_PIDS_LIMIT` | `256` |

Large uploads to [knowledge intake](knowledge-intake.md) use memory.
If uploads fail with a large `max_bytes`, increase `MEMORY_ROUTER_MEM_LIMIT`.

## Secrets as files

Environment variables are easy to see.
`docker inspect` shows them, and a crash report can include them.
Give secrets to the router as files instead.

The router reads each file in `/run/secrets` as the setting with the same name.
For example, the file `/run/secrets/MEMORY_ROUTER_ADMIN_TOKEN` sets `MEMORY_ROUTER_ADMIN_TOKEN`.
The router removes the whitespace at the start and the end of the file.
Use files for these settings:

- `MEMORY_ROUTER_ADMIN_TOKEN` and the other admin tokens
- `MEMORY_ROUTER_TOKEN`, if you do not use a principal registry
- `MEMORY_ROUTER_PRINCIPALS_JSON`
- `HINDSIGHT_API_KEY`
- `QUARANTINE_WRAP_SIDECAR_TOKEN`

If you set the same setting as an environment variable and as a file, the router does not start.
Thus, remove the variable from `.env` when you move it to a file.

Put each secret in its own file on the host.
Make sure that only uid `10001` can read the file.
Compose mounts the file as it is, so the file owner and mode on the host apply in the container:

```bash
mkdir -p secrets
openssl rand -base64 48 | tr -d '\n' > secrets/admin_token
sudo chown 10001:10001 secrets/admin_token
sudo chmod 0400 secrets/admin_token
```

Add the secret in `compose.override.yaml`:

```yaml
services:
  memory-router:
    secrets:
      - source: admin_token
        target: MEMORY_ROUTER_ADMIN_TOKEN

secrets:
  admin_token:
    file: ./secrets/admin_token
```

The router keeps credentials that it issues only as SHA-256 hashes:

- The principal registry keeps the hash of each principal key.
- The OAuth edge keeps the hash of each access token, refresh token and authorization code.

A copy of the database or of the registry does not give working credentials.

## Audit copy off the host

An attacker on the router host can delete rows from the audit log.
To keep a record that the attacker cannot change, send a copy of each audit event to a sink on a different host.
Set `MEMORY_ROUTER_AUDIT_SINK_URL` to the URL of the sink.
If the sink needs a bearer token, give it in the `MEMORY_ROUTER_AUDIT_SINK_TOKEN` secret file.

The router keeps a copy of each new event in the `audit_outbox` table, in the same transaction as the event.
Every 5 seconds, it sends the copies in batches of up to 100 events, oldest first, as a JSON `POST`:

```json
{
  "events": [
    {
      "event_id": "0b6c...",
      "quarantine_id": "oauth_clients",
      "occurred_at": "2026-12-08T10:15:00.000Z",
      "event_type": "oauth_family_revoked",
      "details": {"family": "...", "reason": "owner_revoked", "actor": "..."}
    }
  ]
}
```

After a `2xx` answer, the router deletes the copies.
If the sink does not answer with `2xx` within 10 seconds, the router keeps the copies and tries again later.
The wait between tries increases to a maximum of 5 minutes.
Each failure logs `audit_sink_failed` without the URL.

The router can send an event more than one time, for example after a timeout, or when two cluster replicas send the same batch.
Thus, the sink must ignore an event with an `event_id` that it already has.

The URL must use HTTPS, or HTTP on a private network. It must not contain user information.
Use a sink that only adds data, for example storage with a retention lock.
Do not give the router host credentials that can delete or change the stored events.
The router starts the copy when you set the URL. It does not send events from before that time.

## Notifications and kill switch

The public edge sends a notification when you approve a client, and when a client uses its tokens for the first time.
An unexpected notification can show that a person other than you approved a client.
See [notifications](public-edge.md#notifications).

To stop all connector access quickly:

1. In the console, select **Revoke all** in the **Connectors** section. See [manage connections](public-edge.md#manage-connections).
2. Remove the public route. Use the same port that you used to turn on Funnel:

   ```bash
   tailscale funnel --https=8443 off
   ```

## Checklist for the tailnet and the host

The router cannot do these steps for you. Do them in your tailnet settings and on the host.

### Tailnet

- [ ] Give the router host a tag, for example `tag:router`.
- [ ] Let only your own devices get access to the console and the admin routes on the router host. Funnel traffic comes from the internet and does not use these rules.

  ```json
  {
    "tagOwners": {
      "tag:router": ["you@example.com"]
    },
    "grants": [
      {
        "src": ["you@example.com"],
        "dst": ["tag:router"],
        "ip": ["tcp:443"]
      }
    ]
  }
  ```

- [ ] Use Tailscale SSH with the `check` action. With `check`, you must sign in again before you can connect. The default period is 12 hours. A different `checkPeriod` is available only on some Tailscale plans.

  ```json
  {
    "ssh": [
      {
        "action": "check",
        "src": ["you@example.com"],
        "dst": ["tag:router"],
        "users": ["autogroup:nonroot"]
      }
    ]
  }
  ```

- [ ] Close the SSH port on the host to all networks. Use only Tailscale SSH.

### Host

- [ ] Use a dedicated virtual machine or computer for the router and Hindsight. Do not run other services that face the internet on it.
- [ ] Turn on automatic security updates for the operating system.
- [ ] Turn on full-disk encryption.
- [ ] Encrypt the backups of `/app/data`. Keep the backup key off the router host.
- [ ] Keep the quarantine private key off the router host. See [quarantine key material](../deployment/docker.md#quarantine-key-material).
