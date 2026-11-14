#include "tls.h"

#include "win_util.h"

#define SECURITY_WIN32
#include <security.h>
#include <sspi.h>

#ifndef SCHANNEL_USE_BLACKLISTS
#define SCHANNEL_USE_BLACKLISTS 1
#endif
#include <schannel.h>

#include <algorithm>
#include <cstring>

namespace tls {
namespace {

constexpr int kRecvChunk = 16 * 1024;

std::string FormatMessageText(DWORD code) {
  LPWSTR buffer = nullptr;
  const DWORD length = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
                                          FORMAT_MESSAGE_IGNORE_INSERTS,
                                      nullptr, code, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
                                      reinterpret_cast<LPWSTR>(&buffer), 0, nullptr);
  std::string text;
  if (length != 0 && buffer != nullptr) text = win::Narrow(std::wstring(buffer, length));
  if (buffer != nullptr) LocalFree(buffer);
  text = gh::Trim(text);
  if (text.empty()) text = "无系统消息文本";
  return text;
}

std::string HexCode(DWORD code) {
  char buffer[16];
  std::snprintf(buffer, sizeof(buffer), "0x%08lX", static_cast<unsigned long>(code));
  return buffer;
}

std::string WinErrorText(const char* what, DWORD code) {
  return std::string(what) + " 失败 (win32 " + HexCode(code) + "): " + FormatMessageText(code);
}

std::string SecurityError(const char* what, SECURITY_STATUS status) {
  const DWORD code = static_cast<DWORD>(status);
  return std::string(what) + " 失败 (SEC/HRESULT " + HexCode(code) + "): " + FormatMessageText(code);
}

// Shared Schannel state: socket, credentials, context, pending crypto bytes and
// decrypted plaintext. Both stream classes wrap one of these in their Impl.
struct SchannelConn {
  SOCKET sock = INVALID_SOCKET;
  int ioTimeoutSec = 60;
  bool isServer = false;
  bool timedOut = false;
  bool closed = false;

  CredHandle cred{};
  bool credValid = false;
  CtxtHandle ctx{};
  bool ctxValid = false;
  SecPkgContext_StreamSizes sizes{};
  bool sizesValid = false;

  // Raw (still encrypted) bytes received but not yet consumed by Schannel.
  std::vector<char> pending;
  // Decrypted bytes not yet returned to the caller.
  std::string plain;
  size_t plainOffset = 0;

  // Serializes Schannel context operations between a reader thread and a writer
  // thread that may otherwise run concurrently on the same connection.
  std::mutex ctxMutex;

  ~SchannelConn() {
    ResetSecurity();
    CloseSocket();
  }

  void ApplyTimeouts(int seconds) {
    if (sock == INVALID_SOCKET) return;
    const int bounded = seconds > 0 ? seconds : 1;
    DWORD ms = static_cast<DWORD>(bounded) * 1000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&ms), sizeof(ms));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&ms), sizeof(ms));
  }

  // 1 = received, 0 = clean EOF, -1 = error/timeout (message in *err).
  int RecvRaw(void* buffer, int len, std::string* err) {
    for (;;) {
      const int got = ::recv(sock, static_cast<char*>(buffer), len, 0);
      if (got > 0) return got;
      if (got == 0) return 0;
      const int code = WSAGetLastError();
      if (code == WSAETIMEDOUT) {
        timedOut = true;
        if (err != nullptr) *err = "timeout";
        return -1;
      }
      if (code == WSAEINTR) continue;
      if (err != nullptr) *err = WinErrorText("TLS recv", static_cast<DWORD>(code));
      return -1;
    }
  }

  bool SendRawAll(const void* data, size_t len, std::string* err) {
    const char* bytes = static_cast<const char*>(data);
    size_t sent = 0;
    while (sent < len) {
      const int chunk = static_cast<int>(std::min<size_t>(len - sent, 1u << 20));
      const int got = ::send(sock, bytes + sent, chunk, 0);
      if (got > 0) {
        sent += static_cast<size_t>(got);
        continue;
      }
      if (got == 0) {
        if (err != nullptr) *err = "TLS send 失败: 对端已关闭连接";
        return false;
      }
      const int code = WSAGetLastError();
      if (code == WSAETIMEDOUT) {
        timedOut = true;
        if (err != nullptr) *err = "timeout";
        return false;
      }
      if (code == WSAEINTR) continue;
      if (err != nullptr) *err = WinErrorText("TLS send", static_cast<DWORD>(code));
      return false;
    }
    return true;
  }

  // Sends one output token from Accept/InitializeSecurityContext and releases
  // the buffer that the package allocated (ASC_REQ/ISC_REQ_ALLOCATE_MEMORY).
  bool SendOutputToken(SecBuffer* token, std::string* err) {
    bool ok = true;
    if (token->pvBuffer != nullptr && token->cbBuffer > 0) {
      ok = SendRawAll(token->pvBuffer, token->cbBuffer, err);
    }
    if (token->pvBuffer != nullptr) FreeContextBuffer(token->pvBuffer);
    token->pvBuffer = nullptr;
    token->cbBuffer = 0;
    return ok;
  }

  static void ReleaseToken(SecBuffer* token) {
    if (token->pvBuffer != nullptr) FreeContextBuffer(token->pvBuffer);
    token->pvBuffer = nullptr;
    token->cbBuffer = 0;
  }

  bool QueryStreamSizes(std::string* err) {
    SecPkgContext_StreamSizes value{};
    SECURITY_STATUS status;
    {
      std::lock_guard<std::mutex> lock(ctxMutex);
      status = QueryContextAttributesW(&ctx, SECPKG_ATTR_STREAM_SIZES, &value);
    }
    if (status != SEC_E_OK) {
      if (err != nullptr) *err = SecurityError("QueryContextAttributes(STREAM_SIZES)", status);
      return false;
    }
    sizes = value;
    sizesValid = true;
    return true;
  }

  // Decrypts at least one TLS record. Returns >0 when plaintext is available in
  // |plain|, 0 on a clean close, -1 on error (message in *err).
  int Decrypt(std::string* err) {
    if (!sizesValid) {
      if (err != nullptr) *err = "TLS 握手未完成，无法解密数据";
      return -1;
    }
    for (;;) {
      if (pending.empty()) {
        char chunk[kRecvChunk];
        const int got = RecvRaw(chunk, kRecvChunk, err);
        if (got < 0) return -1;
        if (got == 0) return 0;
        pending.insert(pending.end(), chunk, chunk + got);
      }

      SecBuffer buffers[4];
      buffers[0].BufferType = SECBUFFER_DATA;
      buffers[0].pvBuffer = pending.data();
      buffers[0].cbBuffer = static_cast<unsigned long>(pending.size());
      for (int i = 1; i < 4; ++i) {
        buffers[i].BufferType = SECBUFFER_EMPTY;
        buffers[i].pvBuffer = nullptr;
        buffers[i].cbBuffer = 0;
      }
      SecBufferDesc descriptor;
      descriptor.ulVersion = SECBUFFER_VERSION;
      descriptor.cBuffers = 4;
      descriptor.pBuffers = buffers;

      SECURITY_STATUS status;
      {
        std::lock_guard<std::mutex> lock(ctxMutex);
        status = DecryptMessage(&ctx, &descriptor, 0, nullptr);
      }

      if (status == SEC_E_INCOMPLETE_MESSAGE) {
        char chunk[kRecvChunk];
        const int got = RecvRaw(chunk, kRecvChunk, err);
        if (got < 0) return -1;
        if (got == 0) return 0;
        pending.insert(pending.end(), chunk, chunk + got);
        continue;
      }
      if (status == SEC_I_CONTEXT_EXPIRED) return 0;
      if (status == SEC_I_RENEGOTIATE) {
        std::string renegotiateErr;
        if (!ContinueRenegotiation(&renegotiateErr)) {
          if (err != nullptr) *err = "TLS 重新协商失败: " + renegotiateErr;
          return -1;
        }
        continue;
      }
      if (status == SEC_E_OK) {
        size_t extra = 0;
        const char* data = nullptr;
        size_t dataLength = 0;
        for (int i = 0; i < 4; ++i) {
          if (buffers[i].BufferType == SECBUFFER_DATA) {
            data = static_cast<const char*>(buffers[i].pvBuffer);
            dataLength = buffers[i].cbBuffer;
          } else if (buffers[i].BufferType == SECBUFFER_EXTRA) {
            extra = buffers[i].cbBuffer;
          }
        }
        // Copy the plaintext before compacting the encrypted buffer.
        plain.assign(data != nullptr ? data : "", dataLength);
        plainOffset = 0;
        KeepTail(&pending, extra);
        if (!plain.empty()) return static_cast<int>(plain.size());
        continue;
      }
      if (err != nullptr) *err = SecurityError("DecryptMessage", status);
      return -1;
    }
  }

  int ReadPlain(void* buffer, int len, std::string* err) {
    if (len <= 0) return 0;
    if (plainOffset >= plain.size()) {
      plain.clear();
      plainOffset = 0;
      const int got = Decrypt(err);
      if (got <= 0) return got;
    }
    const size_t available = plain.size() - plainOffset;
    const size_t take = std::min<size_t>(available, static_cast<size_t>(len));
    std::memcpy(buffer, plain.data() + plainOffset, take);
    plainOffset += take;
    if (plainOffset >= plain.size()) {
      plain.clear();
      plainOffset = 0;
    }
    return static_cast<int>(take);
  }

  bool WritePlain(const void* buffer, int len, std::string* err) {
    if (!sizesValid) {
      if (err != nullptr) *err = "TLS 握手未完成，无法发送数据";
      return false;
    }
    const char* bytes = static_cast<const char*>(buffer);
    int remaining = len;
    while (remaining > 0) {
      const int chunk = std::min<int>(remaining, static_cast<int>(sizes.cbMaximumMessage));
      std::vector<char> record(static_cast<size_t>(sizes.cbHeader + chunk + sizes.cbTrailer));
      std::memcpy(record.data() + sizes.cbHeader, bytes, static_cast<size_t>(chunk));

      SecBuffer buffers[3];
      buffers[0].BufferType = SECBUFFER_STREAM_HEADER;
      buffers[0].pvBuffer = record.data();
      buffers[0].cbBuffer = sizes.cbHeader;
      buffers[1].BufferType = SECBUFFER_DATA;
      buffers[1].pvBuffer = record.data() + sizes.cbHeader;
      buffers[1].cbBuffer = static_cast<unsigned long>(chunk);
      buffers[2].BufferType = SECBUFFER_STREAM_TRAILER;
      buffers[2].pvBuffer = record.data() + sizes.cbHeader + chunk;
      buffers[2].cbBuffer = sizes.cbTrailer;
      SecBufferDesc descriptor;
      descriptor.ulVersion = SECBUFFER_VERSION;
      descriptor.cBuffers = 3;
      descriptor.pBuffers = buffers;

      SECURITY_STATUS status;
      {
        std::lock_guard<std::mutex> lock(ctxMutex);
        status = EncryptMessage(&ctx, 0, &descriptor, 0);
      }
      if (status != SEC_E_OK) {
        if (err != nullptr) *err = SecurityError("EncryptMessage", status);
        return false;
      }
      const size_t total = static_cast<size_t>(buffers[0].cbBuffer) +
                           static_cast<size_t>(buffers[1].cbBuffer) +
                           static_cast<size_t>(buffers[2].cbBuffer);
      if (!SendRawAll(record.data(), total, err)) return false;
      bytes += chunk;
      remaining -= chunk;
    }
    return true;
  }

  // Simplified renegotiation: Schannel exposes the handshake continuation through
  // AcceptSecurityContext. Anything unexpected is reported as an error.
  bool ContinueRenegotiation(std::string* err) {
    SecBuffer output{};
    output.BufferType = SECBUFFER_TOKEN;
    output.cbBuffer = 0;
    output.pvBuffer = nullptr;
    SecBufferDesc outputDesc;
    outputDesc.ulVersion = SECBUFFER_VERSION;
    outputDesc.cBuffers = 1;
    outputDesc.pBuffers = &output;

    const DWORD requested = isServer
                                ? (ASC_REQ_SEQUENCE_DETECT | ASC_REQ_REPLAY_DETECT |
                                   ASC_REQ_CONFIDENTIALITY | ASC_REQ_EXTENDED_ERROR |
                                   ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_STREAM)
                                : (ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT |
                                   ISC_REQ_CONFIDENTIALITY | ISC_REQ_EXTENDED_ERROR |
                                   ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM);
    DWORD attributes = 0;
    SECURITY_STATUS status;
    {
      std::lock_guard<std::mutex> lock(ctxMutex);
      if (isServer) {
        status = AcceptSecurityContext(&cred, &ctx, nullptr, requested, 0, nullptr, &outputDesc,
                                       &attributes, nullptr);
      } else {
        status = InitializeSecurityContextW(&cred, &ctx, nullptr, requested, 0, 0, nullptr, 0,
                                            nullptr, &outputDesc, &attributes, nullptr);
      }
    }
    if (status == SEC_E_OK || status == SEC_I_CONTINUE_NEEDED) {
      std::string sendErr;
      const bool sent = SendOutputToken(&output, &sendErr);
      if (!sent) {
        if (err != nullptr) *err = sendErr;
        return false;
      }
      return status == SEC_E_OK || !pending.empty();
    }
    ReleaseToken(&output);
    if (err != nullptr) *err = SecurityError("重新协商", status);
    return false;
  }

  static void KeepTail(std::vector<char>* buffer, size_t extra) {
    if (extra == 0) {
      buffer->clear();
      return;
    }
    if (extra >= buffer->size()) {
      // Nothing (or everything) was consumed; keep the whole tail if it fits.
      if (extra > buffer->size()) buffer->clear();
      return;
    }
    buffer->erase(buffer->begin(), buffer->end() - static_cast<std::ptrdiff_t>(extra));
  }

  void ResetSecurity() {
    if (ctxValid) {
      DeleteSecurityContext(&ctx);
      ctxValid = false;
    }
    if (credValid) {
      FreeCredentialsHandle(&cred);
      credValid = false;
    }
    sizesValid = false;
    plain.clear();
    plainOffset = 0;
    pending.clear();
  }

  void CloseSocket() {
    if (sock != INVALID_SOCKET) {
      ::closesocket(sock);
      sock = INVALID_SOCKET;
    }
  }

  // Best effort close_notify. The caller ignores any failure.
  void ShutdownTls() {
    if (!ctxValid) return;
    DWORD shutdownToken = SCHANNEL_SHUTDOWN;
    SecBuffer control;
    control.BufferType = SECBUFFER_TOKEN;
    control.pvBuffer = &shutdownToken;
    control.cbBuffer = sizeof(shutdownToken);
    SecBufferDesc controlDesc;
    controlDesc.ulVersion = SECBUFFER_VERSION;
    controlDesc.cBuffers = 1;
    controlDesc.pBuffers = &control;

    {
      std::lock_guard<std::mutex> lock(ctxMutex);
      if (ApplyControlToken(&ctx, &controlDesc) != SEC_E_OK) return;
    }

    SecBuffer output{};
    output.BufferType = SECBUFFER_TOKEN;
    output.cbBuffer = 0;
    output.pvBuffer = nullptr;
    SecBufferDesc outputDesc;
    outputDesc.ulVersion = SECBUFFER_VERSION;
    outputDesc.cBuffers = 1;
    outputDesc.pBuffers = &output;

    const DWORD requested = isServer
                                ? (ASC_REQ_SEQUENCE_DETECT | ASC_REQ_REPLAY_DETECT |
                                   ASC_REQ_CONFIDENTIALITY | ASC_REQ_EXTENDED_ERROR |
                                   ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_STREAM)
                                : (ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT |
                                   ISC_REQ_CONFIDENTIALITY | ISC_REQ_EXTENDED_ERROR |
                                   ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM);
    DWORD attributes = 0;
    SECURITY_STATUS status;
    {
      std::lock_guard<std::mutex> lock(ctxMutex);
      if (isServer) {
        status = AcceptSecurityContext(&cred, &ctx, nullptr, requested, 0, nullptr, &outputDesc,
                                       &attributes, nullptr);
      } else {
        status = InitializeSecurityContextW(&cred, &ctx, nullptr, requested, 0, 0, nullptr, 0,
                                            nullptr, &outputDesc, &attributes, nullptr);
      }
    }
    if (status == SEC_E_OK || status == SEC_I_CONTINUE_NEEDED) {
      SendOutputToken(&output, nullptr);
    } else {
      ReleaseToken(&output);
    }
  }

  void CloseAll() {
    if (closed) return;
    closed = true;
    ShutdownTls();
    ResetSecurity();
    CloseSocket();
  }
};

struct InputTokens {
  SecBuffer buffers[2];
  SecBufferDesc descriptor;
  bool present = false;
};

bool PrepareInput(std::vector<char>* pending, InputTokens* input) {
  input->present = !pending->empty();
  if (!input->present) return false;
  input->buffers[0].BufferType = SECBUFFER_TOKEN;
  input->buffers[0].pvBuffer = pending->data();
  input->buffers[0].cbBuffer = static_cast<unsigned long>(pending->size());
  input->buffers[1].BufferType = SECBUFFER_EMPTY;
  input->buffers[1].pvBuffer = nullptr;
  input->buffers[1].cbBuffer = 0;
  input->descriptor.ulVersion = SECBUFFER_VERSION;
  input->descriptor.cBuffers = 2;
  input->descriptor.pBuffers = input->buffers;
  return true;
}

size_t ExtraFrom(const InputTokens& input) {
  if (!input.present) return 0;
  for (int i = 0; i < 2; ++i) {
    if (input.buffers[i].BufferType == SECBUFFER_EXTRA) return input.buffers[i].cbBuffer;
  }
  return 0;
}

bool AcquireServerCredentials(SchannelConn* conn, PCCERT_CONTEXT leaf, std::string* err) {
  if (leaf == nullptr) {
    if (err != nullptr) *err = "TLS 服务端缺少叶证书";
    return false;
  }
  PCCERT_CONTEXT creds[1] = {leaf};

  SCHANNEL_CRED schannelCred{};
  schannelCred.dwVersion = SCHANNEL_CRED_VERSION;
  schannelCred.cCreds = 1;
  schannelCred.paCred = creds;
  schannelCred.grbitEnabledProtocols = 0;
  schannelCred.dwFlags = 0;

  TimeStamp expiry{};
  SECURITY_STATUS status =
      AcquireCredentialsHandleW(nullptr, const_cast<SEC_WCHAR*>(UNISP_NAME_W), SECPKG_CRED_INBOUND,
                                nullptr, &schannelCred, nullptr, nullptr, &conn->cred, &expiry);
  if (status == SEC_E_OK) {
    conn->credValid = true;
    return true;
  }

  // TLS 1.3 and some Windows builds prefer the newer SCH_CREDENTIALS layout.
  SCH_CREDENTIALS schCred{};
  schCred.dwVersion = SCH_CREDENTIALS_VERSION;
  schCred.cCreds = 1;
  schCred.paCred = creds;
  schCred.dwFlags = 0;
  TimeStamp expiry2{};
  const SECURITY_STATUS status2 =
      AcquireCredentialsHandleW(nullptr, const_cast<SEC_WCHAR*>(UNISP_NAME_W), SECPKG_CRED_INBOUND,
                                nullptr, &schCred, nullptr, nullptr, &conn->cred, &expiry2);
  if (status2 != SEC_E_OK) {
    if (err != nullptr) {
      *err = "AcquireCredentialsHandle 失败: SCHANNEL_CRED " +
             SecurityError("(SCHANNEL_CRED)", status) + "; SCH_CREDENTIALS " +
             SecurityError("(SCH_CREDENTIALS)", status2);
    }
    return false;
  }
  conn->credValid = true;
  return true;
}

bool AcquireClientCredentials(SchannelConn* conn, std::string* err) {
  SCHANNEL_CRED cred{};
  cred.dwVersion = SCHANNEL_CRED_VERSION;
  cred.cCreds = 0;
  cred.paCred = nullptr;
  cred.grbitEnabledProtocols = 0;
  cred.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS;

  TimeStamp expiry{};
  const SECURITY_STATUS status =
      AcquireCredentialsHandleW(nullptr, const_cast<SEC_WCHAR*>(UNISP_NAME_W), SECPKG_CRED_OUTBOUND,
                                nullptr, &cred, nullptr, nullptr, &conn->cred, &expiry);
  if (status != SEC_E_OK) {
    if (err != nullptr) *err = SecurityError("AcquireCredentialsHandle(客户端)", status);
    return false;
  }
  conn->credValid = true;
  return true;
}

bool ServerHandshake(SchannelConn* conn, PCCERT_CONTEXT leaf, int timeoutSec, std::string* err) {
  if (!AcquireServerCredentials(conn, leaf, err)) return false;

  conn->ApplyTimeouts(timeoutSec);
  const DWORD requested = ASC_REQ_SEQUENCE_DETECT | ASC_REQ_REPLAY_DETECT |
                          ASC_REQ_CONFIDENTIALITY | ASC_REQ_EXTENDED_ERROR |
                          ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_STREAM;

  bool firstCall = true;
  bool needMore = false;
  bool done = false;
  std::string failure;
  std::string sendErr;

  while (!done) {
    if (!firstCall && (conn->pending.empty() || needMore)) {
      char chunk[kRecvChunk];
      const int got = conn->RecvRaw(chunk, kRecvChunk, &sendErr);
      if (got < 0) {
        failure = sendErr;
        break;
      }
      if (got == 0) {
        failure = "TLS 握手失败: 对端在握手完成前关闭了连接";
        break;
      }
      conn->pending.insert(conn->pending.end(), chunk, chunk + got);
      needMore = false;
    }

    InputTokens input;
    const bool haveInput = PrepareInput(&conn->pending, &input);
    SecBuffer output{};
    output.BufferType = SECBUFFER_TOKEN;
    output.cbBuffer = 0;
    output.pvBuffer = nullptr;
    SecBufferDesc outputDesc;
    outputDesc.ulVersion = SECBUFFER_VERSION;
    outputDesc.cBuffers = 1;
    outputDesc.pBuffers = &output;

    DWORD attributes = 0;
    const SECURITY_STATUS status =
        AcceptSecurityContext(&conn->cred, conn->ctxValid ? &conn->ctx : nullptr,
                              haveInput ? &input.descriptor : nullptr, requested, 0,
                              conn->ctxValid ? nullptr : &conn->ctx, &outputDesc, &attributes,
                              nullptr);
    firstCall = false;
    if (status == SEC_I_CONTINUE_NEEDED || status == SEC_E_OK || status == SEC_I_COMPLETE_NEEDED ||
        status == SEC_I_COMPLETE_AND_CONTINUE) {
      conn->ctxValid = true;
    }

    const size_t extra = ExtraFrom(input);

    if (status == SEC_I_CONTINUE_NEEDED) {
      if (!conn->SendOutputToken(&output, &sendErr)) {
        failure = sendErr;
        break;
      }
      if (haveInput) SchannelConn::KeepTail(&conn->pending, extra);
      continue;
    }
    if (status == SEC_I_COMPLETE_AND_CONTINUE || status == SEC_I_COMPLETE_NEEDED) {
      const SECURITY_STATUS complete = CompleteAuthToken(&conn->ctx, &outputDesc);
      if (complete != SEC_E_OK) {
        SchannelConn::ReleaseToken(&output);
        failure = SecurityError("CompleteAuthToken", complete);
        break;
      }
      if (haveInput) SchannelConn::KeepTail(&conn->pending, extra);
      if (!conn->SendOutputToken(&output, &sendErr)) {
        failure = sendErr;
        break;
      }
      if (status == SEC_I_COMPLETE_NEEDED) done = true;
      continue;
    }
    if (status == SEC_E_OK) {
      if (haveInput) SchannelConn::KeepTail(&conn->pending, extra);
      if (!conn->SendOutputToken(&output, &sendErr)) {
        failure = sendErr;
        break;
      }
      done = true;
      continue;
    }
    if (status == SEC_E_INCOMPLETE_MESSAGE) {
      SchannelConn::ReleaseToken(&output);
      needMore = true;
      continue;
    }
    SchannelConn::ReleaseToken(&output);
    failure = SecurityError("AcceptSecurityContext", status);
    break;
  }

  conn->ApplyTimeouts(conn->ioTimeoutSec);
  if (!failure.empty()) {
    if (err != nullptr) *err = failure;
    return false;
  }
  std::string sizesErr;
  if (!conn->QueryStreamSizes(&sizesErr)) {
    if (err != nullptr) *err = sizesErr;
    return false;
  }
  return true;
}

bool ValidatePeerCertificate(SchannelConn* conn, const std::string& host, std::string* err) {
  PCCERT_CONTEXT peer = nullptr;
  SECURITY_STATUS status;
  {
    std::lock_guard<std::mutex> lock(conn->ctxMutex);
    status = QueryContextAttributesW(&conn->ctx, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &peer);
  }
  if (status != SEC_E_OK || peer == nullptr) {
    if (err != nullptr) *err = SecurityError("QueryContextAttributes(REMOTE_CERT_CONTEXT)", status);
    return false;
  }

  const std::wstring wideHost = win::Widen(host);
  CERT_CHAIN_PARA chainPara{};
  chainPara.cbSize = sizeof(chainPara);
  PCCERT_CHAIN_CONTEXT chain = nullptr;
  const BOOL chainOk =
      CertGetCertificateChain(nullptr, peer, nullptr, peer->hCertStore, &chainPara, 0, nullptr, &chain);
  if (!chainOk || chain == nullptr) {
    const DWORD code = GetLastError();
    CertFreeCertificateContext(peer);
    if (err != nullptr) *err = WinErrorText("CertGetCertificateChain", code);
    return false;
  }

  CERT_CHAIN_POLICY_PARA policy{};
  policy.cbSize = sizeof(policy);
  policy.dwFlags = 0;
  SSL_EXTRA_CERT_CHAIN_POLICY_PARA sslExtra{};
  sslExtra.cbSize = sizeof(sslExtra);
  sslExtra.dwAuthType = AUTHTYPE_SERVER;
  sslExtra.fdwChecks = 0;
  sslExtra.pwszServerName = const_cast<wchar_t*>(wideHost.c_str());
  policy.pvExtraPolicyPara = &sslExtra;

  CERT_CHAIN_POLICY_STATUS policyStatus{};
  policyStatus.cbSize = sizeof(policyStatus);
  const BOOL policyOk =
      CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, chain, &policy, &policyStatus);
  const DWORD win32Error = policyOk ? 0 : GetLastError();
  const DWORD chainError = policyStatus.dwError;
  CertFreeCertificateChain(chain);
  CertFreeCertificateContext(peer);

  if (!policyOk && chainError == 0) {
    if (err != nullptr) *err = WinErrorText("CertVerifyCertificateChainPolicy", win32Error);
    return false;
  }
  if (chainError != 0) {
    if (err != nullptr) {
      *err = "对端证书校验失败 (dwError=" + HexCode(chainError) + "): " +
             FormatMessageText(chainError);
    }
    return false;
  }
  return true;
}

bool ClientHandshake(SchannelConn* conn, const std::string& targetHost, bool insecure,
                     int timeoutSec, std::string* err) {
  conn->ApplyTimeouts(timeoutSec);
  const DWORD requested = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT |
                          ISC_REQ_CONFIDENTIALITY | ISC_REQ_EXTENDED_ERROR |
                          ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM;
  const std::wstring wideHost = win::Widen(targetHost);

  bool firstCall = true;
  bool needMore = false;
  bool done = false;
  std::string failure;
  std::string sendErr;

  while (!done) {
    if (!firstCall && (conn->pending.empty() || needMore)) {
      char chunk[kRecvChunk];
      const int got = conn->RecvRaw(chunk, kRecvChunk, &sendErr);
      if (got < 0) {
        failure = sendErr;
        break;
      }
      if (got == 0) {
        failure = "TLS 握手失败: 对端在握手完成前关闭了连接";
        break;
      }
      conn->pending.insert(conn->pending.end(), chunk, chunk + got);
      needMore = false;
    }

    InputTokens input;
    const bool haveInput = PrepareInput(&conn->pending, &input);
    SecBuffer output{};
    output.BufferType = SECBUFFER_TOKEN;
    output.cbBuffer = 0;
    output.pvBuffer = nullptr;
    SecBufferDesc outputDesc;
    outputDesc.ulVersion = SECBUFFER_VERSION;
    outputDesc.cBuffers = 1;
    outputDesc.pBuffers = &output;

    DWORD attributes = 0;
    const SECURITY_STATUS status = InitializeSecurityContextW(
        &conn->cred, conn->ctxValid ? &conn->ctx : nullptr,
        const_cast<SEC_WCHAR*>(wideHost.c_str()), requested, 0, 0,
        haveInput ? &input.descriptor : nullptr, 0, conn->ctxValid ? nullptr : &conn->ctx,
        &outputDesc, &attributes, nullptr);
    firstCall = false;
    if (status == SEC_I_CONTINUE_NEEDED || status == SEC_E_OK || status == SEC_I_COMPLETE_NEEDED ||
        status == SEC_I_COMPLETE_AND_CONTINUE) {
      conn->ctxValid = true;
    }

    const size_t extra = ExtraFrom(input);

    if (status == SEC_I_CONTINUE_NEEDED) {
      if (!conn->SendOutputToken(&output, &sendErr)) {
        failure = sendErr;
        break;
      }
      if (haveInput) SchannelConn::KeepTail(&conn->pending, extra);
      continue;
    }
    if (status == SEC_I_COMPLETE_AND_CONTINUE || status == SEC_I_COMPLETE_NEEDED) {
      const SECURITY_STATUS complete = CompleteAuthToken(&conn->ctx, &outputDesc);
      if (complete != SEC_E_OK) {
        SchannelConn::ReleaseToken(&output);
        failure = SecurityError("CompleteAuthToken", complete);
        break;
      }
      if (haveInput) SchannelConn::KeepTail(&conn->pending, extra);
      if (!conn->SendOutputToken(&output, &sendErr)) {
        failure = sendErr;
        break;
      }
      if (status == SEC_I_COMPLETE_NEEDED) done = true;
      continue;
    }
    if (status == SEC_E_OK) {
      if (haveInput) SchannelConn::KeepTail(&conn->pending, extra);
      if (!conn->SendOutputToken(&output, &sendErr)) {
        failure = sendErr;
        break;
      }
      done = true;
      continue;
    }
    if (status == SEC_E_INCOMPLETE_MESSAGE) {
      SchannelConn::ReleaseToken(&output);
      needMore = true;
      continue;
    }
    if (status == SEC_I_INCOMPLETE_CREDENTIALS) {
      SchannelConn::ReleaseToken(&output);
      failure = "服务端要求客户端证书，gh_proxy 未配置客户端证书";
      break;
    }
    SchannelConn::ReleaseToken(&output);
    failure = SecurityError("InitializeSecurityContext", status);
    break;
  }

  conn->ApplyTimeouts(conn->ioTimeoutSec);
  if (!failure.empty()) {
    if (err != nullptr) *err = failure;
    return false;
  }
  std::string sizesErr;
  if (!conn->QueryStreamSizes(&sizesErr)) {
    if (err != nullptr) *err = sizesErr;
    return false;
  }

  if (insecure) {
    // Skip validation but still release the peer certificate context.
    PCCERT_CONTEXT peer = nullptr;
    SECURITY_STATUS status;
    {
      std::lock_guard<std::mutex> lock(conn->ctxMutex);
      status = QueryContextAttributesW(&conn->ctx, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &peer);
    }
    if (status == SEC_E_OK && peer != nullptr) CertFreeCertificateContext(peer);
    return true;
  }
  return ValidatePeerCertificate(conn, targetHost, err);
}

}  // namespace

struct ServerStream::Impl {
  SchannelConn conn;
  PCCERT_CONTEXT leaf = nullptr;
  std::string initError;
  bool handshakeDone = false;

  Impl() { conn.isServer = true; }
  ~Impl() { conn.CloseAll(); }
};

struct ClientStream::Impl {
  SchannelConn conn;
  std::string targetHost;
  bool insecure = false;
  std::string initError;
  bool handshakeDone = false;

  Impl() { conn.isServer = false; }
  ~Impl() { conn.CloseAll(); }
};

ServerStream::ServerStream(SOCKET socket, PCCERT_CONTEXT leaf, int ioTimeoutSec)
    : impl_(new Impl()) {
  impl_->conn.sock = socket;
  impl_->conn.ioTimeoutSec = ioTimeoutSec > 0 ? ioTimeoutSec : 60;
  impl_->leaf = leaf;
  impl_->initError.clear();
  std::string error;
  if (!AcquireServerCredentials(&impl_->conn, leaf, &error)) impl_->initError = error;
}

ServerStream::~ServerStream() {
  if (impl_) impl_->conn.CloseAll();
}

bool ServerStream::Handshake(int timeoutSec, std::string* err) {
  if (err != nullptr) err->clear();
  if (impl_->handshakeDone) return true;
  if (!impl_->initError.empty()) {
    if (err != nullptr) *err = impl_->initError;
    return false;
  }
  if (!ServerHandshake(&impl_->conn, impl_->leaf, timeoutSec, err)) return false;
  impl_->handshakeDone = true;
  return true;
}

int ServerStream::Read(void* buf, int len, std::string* err) {
  if (err != nullptr) err->clear();
  if (!impl_->handshakeDone) {
    if (err != nullptr) *err = "TLS 握手未完成";
    return -1;
  }
  return impl_->conn.ReadPlain(buf, len, err);
}

bool ServerStream::WriteAll(const void* buf, int len, std::string* err) {
  if (err != nullptr) err->clear();
  if (!impl_->handshakeDone) {
    if (err != nullptr) *err = "TLS 握手未完成";
    return false;
  }
  return impl_->conn.WritePlain(buf, len, err);
}

SOCKET ServerStream::Raw() const { return impl_ ? impl_->conn.sock : INVALID_SOCKET; }

bool ServerStream::TimedOut() const { return impl_ && impl_->conn.timedOut; }

void ServerStream::Close() {
  if (impl_) impl_->conn.CloseAll();
}

ClientStream::ClientStream(SOCKET socket, std::string targetHost, bool insecure, int ioTimeoutSec)
    : impl_(new Impl()) {
  impl_->conn.sock = socket;
  impl_->conn.ioTimeoutSec = ioTimeoutSec > 0 ? ioTimeoutSec : 60;
  impl_->targetHost = std::move(targetHost);
  impl_->insecure = insecure;
  std::string error;
  if (!AcquireClientCredentials(&impl_->conn, &error)) impl_->initError = error;
}

ClientStream::~ClientStream() {
  if (impl_) impl_->conn.CloseAll();
}

bool ClientStream::Handshake(int timeoutSec, std::string* err) {
  if (err != nullptr) err->clear();
  if (impl_->handshakeDone) return true;
  if (!impl_->initError.empty()) {
    if (err != nullptr) *err = impl_->initError;
    return false;
  }
  if (!ClientHandshake(&impl_->conn, impl_->targetHost, impl_->insecure, timeoutSec, err)) {
    return false;
  }
  impl_->handshakeDone = true;
  return true;
}

int ClientStream::Read(void* buf, int len, std::string* err) {
  if (err != nullptr) err->clear();
  if (!impl_->handshakeDone) {
    if (err != nullptr) *err = "TLS 握手未完成";
    return -1;
  }
  return impl_->conn.ReadPlain(buf, len, err);
}

bool ClientStream::WriteAll(const void* buf, int len, std::string* err) {
  if (err != nullptr) err->clear();
  if (!impl_->handshakeDone) {
    if (err != nullptr) *err = "TLS 握手未完成";
    return false;
  }
  return impl_->conn.WritePlain(buf, len, err);
}

SOCKET ClientStream::Raw() const { return impl_ ? impl_->conn.sock : INVALID_SOCKET; }

bool ClientStream::TimedOut() const { return impl_ && impl_->conn.timedOut; }

void ClientStream::Close() {
  if (impl_) impl_->conn.CloseAll();
}

}  // namespace tls
