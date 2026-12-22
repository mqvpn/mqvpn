// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/* libFuzzer target: control-API request bytes -> dispatch() (yyjson parsing,
 * per-command argument extraction, error replies). The control socket is
 * unauthenticated and can bind any address, so the parser must survive
 * arbitrary bytes.
 *
 * Includes control_socket.c to reach its statics. cs.server stays NULL: every
 * mqvpn_server_* call the handlers make NULL-guards, so this covers dispatch
 * and argument extraction but not the library side of the commands.
 * Not covered: ctrl_on_read's framing (needs a real fd and event loop).
 * Inputs longer than CTRL_MAX_REQ are dropped, as ctrl_on_read caps there.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "platform/linux/control_socket.c"

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size > CTRL_MAX_REQ) return 0;

    char req[CTRL_MAX_REQ + 1];
    memcpy(req, data, size);
    req[size] = '\0';

    /* NULL server and gro pointers are safe: see the file comment. */
    ctrl_socket_t cs;
    memset(&cs, 0, sizeof(cs));

    /* static: 1 MiB is too big for the stack; inputs run sequentially. */
    static char resp[CTRL_MAX_RESP_BYTES];
    (void)dispatch(req, resp, sizeof(resp), &cs);
    return 0;
}
