# Linux multi-worker server

The Linux entry point in `../platform_linux.c` selects this runner for
`Workers > 1`. The default single-worker server uses its own event loop.
Both build each engine's configuration through `../server_config_bridge.c`.
When merging upstream server options, put common setters there and extend
`tests/test_config_bridge.c`. Apply only the worker shard in `worker.c`.
Keep the Hybrid and fixed-IP startup checks in the runner. Fixed addresses
can route packets to a different worker from the one owning the connection,
so the control backend also rejects fixed-IP user additions.

| File | Responsibility |
| --- | --- |
| `server_mt.c` | Shared sockets and TUN, thread startup, affinity and ordered cleanup |
| `dispatcher.c` | UDP and TUN reads, worker selection, wakeups and signals |
| `worker.c` | Per-worker engine setup, callbacks, queue draining and ticks |
| `control.c` | Dispatch control requests to owning threads and combine results |
| `server_mt_ctrl.c` | Independently testable rules for combining control replies |
| `server_mt_route.c`, `server_mt_ring.h` | Packet routing and single-producer/single-consumer queues |

The main thread creates engines serially before launching workers. Each
worker starts and ticks its own engine. Control operations run synchronously
on the owning worker. Keep JSON handling in `../control_socket.c`.

During teardown, stop accepting control requests, join workers, then destroy
engines while the shared UDP and TUN descriptors are still open. The same
cleanup path must handle a partially prepared worker.

Run Debug sanitizer tests as described in CONTRIBUTING.md. For control API
changes run `scripts/ci_e2e/run_control_api_test.sh` both with the default
and with `MQVPN_E2E_WORKERS=3` in a root netns test environment. Phase J
checks fixed IP assignment with one worker and refusal with multiple
workers. Also run `scripts/ci_e2e/run_redundant_dedup_test.sh` with
`MQVPN_E2E_WORKERS=3` to check the per-client dedup counters.
