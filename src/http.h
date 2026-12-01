#pragma once
// HTTP/1.x helpers shared by the plain-HTTP and TLS-MITM listeners.
//
// This module is intentionally self-contained: it depends only on common.h so
// that it can be unit tested on its own (tests/http_tests.cpp links only
// http.cpp).

#include "common.h"

namespace gh::http {

// First line of an HTTP request.
struct RequestHead {
  std::string method;   // e.g. "GET"
  std::string target;   // e.g. "/x" or "http://host/x" for the absolute form
  std::string version;  // e.g. "HTTP/1.1"
};

// Reads from |client| until the terminating CRLFCRLF of the request head.
//
// On success |head| contains everything up to and including the final
// CRLFCRLF, |extra| contains any bytes read past the head (a pipelined body),
// and |req| holds the parsed request line. Returns false with a description in
// |err| when the peer closes early, exceeds 32768 bytes without a terminator,
// sends an unparsable request line, or the read times out. |timeoutSec| bounds
// the whole head read (<= 0 disables the extra deadline and relies on the
// stream's own read timeout).
bool ReadRequestHead(Stream& client, std::string* head, std::string* extra,
                     RequestHead* req, int timeoutSec, std::string* err);

// Extracts the first Host header from a complete request head. Returns a
// lower-cased hostname without any port, or an empty string when the header is
// missing or malformed.
std::string HostFromHead(const std::string& head);

// Produces the request head that is forwarded to the mirror:
//  * every header line is preserved verbatim (order, case, value);
//  * the Host value is replaced by |hostHeader| (exactly one Host is emitted;
//    a missing one is inserted right after the request line);
//  * absolute-form request targets are reduced to origin-form;
//  * Proxy-Connection headers are dropped;
//  * with an Upgrade header the original Connection header(s) are kept (a
//    "Connection: Upgrade" is injected when missing) and *is_upgrade = true;
//  * otherwise all Connection headers collapse into one "Connection: close";
//  * every line in |extraHeaders| ("Name: value") is appended, replacing an
//    original header with the same name (case-insensitive).
// Returns the rewritten head, or an empty string with |err| set when |head|
// does not contain a complete, valid request line. The original line ending
// style (CRLF or LF) is preserved.
std::string RewriteRequestHead(const std::string& head, const std::string& hostHeader,
                               bool* is_upgrade, std::string* err,
                               const std::vector<std::string>& extraHeaders = {});

// Bidirectional relay between two streams using select().
//
// Returns 0 for a clean end (EOF in the direction that terminates the relay, or
// an idle timeout described in |err|) and -1 for a read/write failure
// (described in |err|). When |close_on_upstream_eof| is true an upstream EOF
// ends the relay immediately (plain HTTP semantics). When it is false the relay
// keeps forwarding until both sides have reached EOF (used for upgraded
// connections). A client EOF is forwarded to the upstream as a half-close.
int RelayStreams(Stream& client, Stream& upstream, int idleSec, bool close_on_upstream_eof,
                 std::string* err);

// Writes a minimal HTTP/1.1 response with a text/plain body. Returns false when
// the write fails. |close| adds "Connection: close".
bool SendSimpleResponse(Stream& client, int code, const char* reason, const std::string& body,
                        bool close);

}  // namespace gh::http
