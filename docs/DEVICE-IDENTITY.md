# Device authentication and recovery

Agents keep their existing enrollment credential and pinned Ed25519 policy-signing key. A provisioned agent also presents its own X.509 certificate over HTTPS and sends a random 128-bit nonce and UTC timestamp on every API call. The API matches the verified certificate URI to the credential’s enrolled device ID. A shared database constraint admits each nonce once per device within the five-minute clock window. Synchronize API and endpoint clocks before enabling the pilot.

## Provision a pilot

1. Deploy the server first with `DLP_DEVICE_MTLS=off` (default). Run the normal database migration. It adds the nonce table and expiry index on both database backends. Assign the pilot devices to a dedicated enrollment group.
2. On the offline issuer run `python scripts/device_ca.py init device-ca`. Enter an issuer passphrase and restrict the directory to the issuer operator. Back up the encrypted key and passphrase separately. Copy only `issuer.pem` to the API.
3. Give the agent a server URL with a valid server certificate. The repository's Gunicorn listener must terminate the device TLS session directly. A TCP load balancer or nginx stream passthrough can front this listener. With the existing container entrypoint, mount the files read-only and set `GUNICORN_CMD_ARGS="--certfile=/tls/server.pem --keyfile=/tls/server.key --ca-certs=/tls/issuer.pem --cert-reqs=1"`. This requests a client certificate and verifies each presented chain against the dedicated device CA. It also permits enrollment and web console connections. An HTTP reverse proxy that terminates TLS, or a plain Waitress listener, cannot supply the verified socket required by this implementation. Test the actual listener before switching modes. Use the same enforcement settings across all API instances.
4. Upgrade an enrolled Windows agent. From the authorized maintenance account, run `dlp-agent.exe device-identity request device.csr`. Transfer the CSR through your device-management channel. Match its source to the device ID in fleet inventory. On the issuer run `python scripts/device_ca.py issue device-ca <enrolled-agent-id> device.csr device.pem`. The issuer checks the CSR signature and device URI. Device certificates expire after at most 90 days.
5. Return the certificate to that endpoint. During an authorized service maintenance window, stop the agent, run `dlp-agent.exe device-identity install device.pem`, then start the DLPAgent service. The private key stays in the agent data directory under Windows DPAPI and existing ACLs. Review heartbeat, policy serial and endpoint ingest.
6. Set `DLP_DEVICE_MTLS=pilot` and `DLP_DEVICE_MTLS_GROUPS=finance-pcs` (substitute the actual group or comma-separated groups), then restart API workers. Confirm that a credential-only request for a pilot device receives HTTP 403 and the provisioned device reports successfully. Other groups and existing shared ingest-service credentials remain compatible in pilot mode.
7. Use `DLP_DEVICE_MTLS=required` after migrating every endpoint producer. This also requires device authentication on the endpoint ingest API. Inventory any shared-token endpoint connectors first. Token-based bootstrap enrollment remains available for new devices.

## Rotation, revocation and rollback

Repeat the CSR and issuance steps before expiry. The pending key is separate from the active key until installation. The previous certificate can still authenticate until expiry with a valid credential for the same device. For suspected compromise, revoke the device credential in fleet management, retire its identity and enroll a replacement with a new device ID. This workflow has no per-certificate revocation list.

To roll back enforcement, restore the prior group list or set `DLP_DEVICE_MTLS=off` on every worker and restart the API. Keep verified server HTTPS, the cached signed policies, the protected agent configuration and the new database table. For issuer rotation, trust both issuer certificates during migration, reissue the fleet, and remove the retired issuer from every API listener.

## Verification

Run `python -m pytest tests/test_device_tls.py tests/test_agent_fleet.py` and run `go test ./...` from the agent directory. The TLS integration uses a loopback Flask listener and synthetic certificates. Repeat the checks on the deployed TLS listener, including revocation, clock synchronization, and replay across two API workers using the shared production database.
