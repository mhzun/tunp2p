# TunP2P

TUN-based P2P networking.

- `client/` — Go core (`tunp2p-core`) + Python launcher (PyInstaller packaging, single-instance lock, core token management)
- `server/` — Go signaling/relay server
- See `client/HANDOFF.md` for build & release handoff notes

Note: `client/tools/` (local Go toolchain source used for building the client) is intentionally excluded.

MIT License
