// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The Shared Signals receiver and the session index under concurrency.
// Threads start together at a barrier and repeat for many rounds; the Docker
// test stage runs these under ThreadSanitizer as well.
//
//   concurrency_tests <case>
//
//   concurrency_ssf_subject_order       track and untrack of the same person on
//                                       two threads leave the transmitter's last
//                                       word on that person matching the index
//   concurrency_ssf_stop_during_start   stop() during start() wins: start fails,
//                                       no poll and no callback after stop returns
//   concurrency_ssf_poll_versus_stop    poll_once on many threads while the
//                                       receiver is stopped and started
//   concurrency_ssf_revoked_one_person  session-revoked for A, with A and B signed
//                                       in, ends A's sessions only
//   concurrency_session_index           add, remove, take and find on one index
//                                       from many threads, nothing lost
//
// The stub transmitter binds 127.0.0.1 on a port the kernel picks.

#include <algorithm>

#include "iya/saml.hpp"
#include "internal.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <limits>
#include <chrono>
#include <ctime>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <tuple>
#include <vector>

namespace {

using iya::saml::Json;

int g_failed = 0;

void expect(bool ok, const std::string& what) {
  if (ok) return;
  std::cerr << "FAIL " << what << "\n";
  g_failed++;
}

// ---------------------------------------------------------------------------
// A barrier: every thread waits until all have arrived, then all go at once.
// ---------------------------------------------------------------------------

class Barrier {
 public:
  explicit Barrier(int count) : count_(count) {}
  void wait() {
    std::unique_lock<std::mutex> lock(mu_);
    int generation = generation_;
    if (++arrived_ == count_) {
      arrived_ = 0;
      generation_++;
      cv_.notify_all();
      return;
    }
    cv_.wait(lock, [&] { return generation != generation_; });
  }

 private:
  std::mutex mu_;
  std::condition_variable cv_;
  int count_;
  int arrived_ = 0;
  int generation_ = 0;
};

// ---------------------------------------------------------------------------
// A small HTTP/1.1 server, one request per connection, each on a thread of
// its own. The destructor waits for every one of those threads.
// ---------------------------------------------------------------------------

struct Request {
  std::string method;
  std::string path;
  std::string body;
};

struct Reply {
  int status = 200;
  std::string body;
};

class Stub {
 public:
  using Handler = std::function<Reply(const Request&)>;

  explicit Stub(Handler handler) : handler_(std::move(handler)) {
    fd_ = socket(AF_INET, SOCK_STREAM, 0);
    int yes = 1;
    setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof addr);
    listen(fd_, 128);
    socklen_t len = sizeof addr;
    getsockname(fd_, reinterpret_cast<sockaddr*>(&addr), &len);
    url_ = "http://127.0.0.1:" + std::to_string(ntohs(addr.sin_port));
    thread_ = std::thread([this] { run(); });
  }

  ~Stub() {
    stop_ = true;
    if (thread_.joinable()) thread_.join();
    std::unique_lock<std::mutex> lock(mu_);
    cv_.wait(lock, [this] { return serving_ == 0; });
    lock.unlock();
    close(fd_);
  }

  const std::string& url() const { return url_; }

 private:
  void run() {
    while (!stop_) {
      pollfd p{fd_, POLLIN, 0};
      if (::poll(&p, 1, 50) <= 0) continue;
      int client = accept(fd_, nullptr, nullptr);
      if (client < 0) continue;
      {
        std::lock_guard<std::mutex> lock(mu_);
        serving_++;
      }
      std::thread([this, client] {
        serve(client);
        std::lock_guard<std::mutex> lock(mu_);
        serving_--;
        cv_.notify_all();
      }).detach();
    }
  }

  void serve(int client) {
    std::string data;
    char buf[4096];
    size_t split = std::string::npos;
    while ((split = data.find("\r\n\r\n")) == std::string::npos) {
      ssize_t n = recv(client, buf, sizeof buf, 0);
      if (n <= 0) break;
      data.append(buf, static_cast<size_t>(n));
    }
    Request request;
    if (split != std::string::npos) {
      std::istringstream head(data.substr(0, split));
      std::string line;
      std::getline(head, line);
      std::istringstream first(line);
      first >> request.method >> request.path;
      size_t want = 0;
      while (std::getline(head, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        size_t colon = line.find(':');
        if (colon == std::string::npos) continue;
        std::string name = line.substr(0, colon);
        for (char& c : name) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (name == "content-length") want = std::strtoul(line.c_str() + colon + 1, nullptr, 10);
      }
      std::string body = data.substr(split + 4);
      while (body.size() < want) {
        ssize_t n = recv(client, buf, sizeof buf, 0);
        if (n <= 0) break;
        body.append(buf, static_cast<size_t>(n));
      }
      request.body = body.substr(0, want);
    }
    Reply reply;
    try {
      reply = handler_(request);
    } catch (const std::exception&) {
      reply.status = 500;
      reply.body = "{}";
    }
    std::string out = "HTTP/1.1 " + std::to_string(reply.status) + " X\r\nContent-Type: application/json\r\nContent-Length: " +
                      std::to_string(reply.body.size()) + "\r\nConnection: close\r\n\r\n" + reply.body;
    size_t sent = 0;
    while (sent < out.size()) {
      ssize_t n = send(client, out.data() + sent, out.size() - sent, MSG_NOSIGNAL);
      if (n <= 0) break;
      sent += static_cast<size_t>(n);
    }
    close(client);
  }

  Handler handler_;
  int fd_ = -1;
  std::string url_;
  std::atomic<bool> stop_{false};
  std::thread thread_;
  std::mutex mu_;
  std::condition_variable cv_;
  int serving_ = 0;
};

// ---------------------------------------------------------------------------
// The transmitter: configuration, keys, one poll stream, Add/Remove Subject.
// ---------------------------------------------------------------------------

std::string b64url(const std::string& data) { return iya::saml::b64url_encode(data); }

std::string bn_b64url(EVP_PKEY* key, const char* name) {
  BIGNUM* bn = nullptr;
  EVP_PKEY_get_bn_param(key, name, &bn);
  std::string raw(static_cast<size_t>(BN_num_bytes(bn)), '\0');
  BN_bn2bin(bn, reinterpret_cast<unsigned char*>(raw.data()));
  BN_free(bn);
  return b64url(raw);
}

struct SubjectOp {
  bool add;
  std::string format;
  std::string value;
};

class Transmitter {
 public:
  Transmitter() : key_(EVP_RSA_gen(2048)), stub_([this](const Request& r) { return handle(r); }) {
    jwk_ = "{\"kty\":\"RSA\",\"kid\":\"k1\",\"alg\":\"RS256\",\"use\":\"sig\",\"n\":\"" + bn_b64url(key_, OSSL_PKEY_PARAM_RSA_N) + "\",\"e\":\"" +
           bn_b64url(key_, OSSL_PKEY_PARAM_RSA_E) + "\"}";
  }
  ~Transmitter() {
    release();
    // The stub (a member) is destroyed after this body, waiting for its
    // threads; none of them reads the key.
    EVP_PKEY_free(key_);
  }

  const std::string& url() const { return stub_.url(); }

  // The next GET of the configuration waits in the stub until release().
  // From now on the discovery document names jwks_uri twice, the first time
  // with an address that does not answer.
  void repeat_in_discovery() { repeat_ = true; }
  // From now on a poll answers 200 with a body that names "sets" twice.
  void repeat_in_poll() { repeat_poll_ = true; }

  void hold_discovery() {
    std::lock_guard<std::mutex> lock(mu_);
    hold_ = true;
    entered_ = false;
    released_ = false;
  }
  bool wait_entered(int seconds) {
    std::unique_lock<std::mutex> lock(mu_);
    return cv_.wait_for(lock, std::chrono::seconds(seconds), [this] { return entered_; });
  }
  void release() {
    std::lock_guard<std::mutex> lock(mu_);
    released_ = true;
    cv_.notify_all();
  }

  int polls() const { return polls_.load(); }

  std::vector<SubjectOp> ops() {
    std::lock_guard<std::mutex> lock(mu_);
    return ops_;
  }

  // The last Add or Remove Subject the stub received for value, or "".
  std::string last_op(const std::string& value) {
    std::lock_guard<std::mutex> lock(mu_);
    for (auto it = ops_.rbegin(); it != ops_.rend(); ++it) {
      if (it->value == value) return it->add ? "add" : "remove";
    }
    return "";
  }

  // iat_offset: seconds added to now for the SET's iat.
  std::string put_set(const std::string& event_type, const std::string& sub_id_json, long iat_offset = 0) {
    std::string jti = iya::saml::new_id().substr(1);
    std::string iat = std::to_string(static_cast<long long>(std::time(nullptr)) + iat_offset);
    std::string payload = "{\"iss\":\"" + url() + "\",\"aud\":\"my-app\",\"jti\":\"" + jti + "\",\"iat\":" + iat + ",\"sub_id\":" + sub_id_json +
                          ",\"events\":{\"" + event_type + "\":{\"event_timestamp\":1}}}";
    std::string signing = b64url("{\"alg\":\"RS256\",\"kid\":\"k1\",\"typ\":\"secevent+jwt\"}") + "." + b64url(payload);
    std::string token = signing + "." + b64url(iya::saml::rsa_sign_pkcs1(key_, signing, EVP_sha256()));
    std::lock_guard<std::mutex> lock(mu_);
    sets_.emplace_back(jti, token);
    return jti;
  }

  bool acked(const std::string& jti) {
    std::lock_guard<std::mutex> lock(mu_);
    return acked_.count(jti) > 0;
  }

 private:
  Reply handle(const Request& request) {
    Reply reply;
    const std::string& base = url();
    if (request.path == "/.well-known/ssf-configuration") {
      std::unique_lock<std::mutex> lock(mu_);
      if (hold_) {
        hold_ = false;
        entered_ = true;
        cv_.notify_all();
        cv_.wait(lock, [this] { return released_; });
      }
      reply.body = "{\"issuer\":\"" + base + "\"," + (repeat_ ? "\"jwks_uri\":\"" + base + "/nowhere\"," : std::string()) +
                   "\"jwks_uri\":\"" + base + "/jwks\",\"configuration_endpoint\":\"" + base +
                   "/ssf/stream\",\"add_subject_endpoint\":\"" + base + "/ssf/subjects/add\",\"remove_subject_endpoint\":\"" + base +
                   "/ssf/subjects/remove\",\"delivery_methods_supported\":[\"urn:ietf:rfc:8936\"]}";
      return reply;
    }
    if (request.path == "/jwks") {
      reply.body = "{\"keys\":[" + jwk_ + "]}";
      return reply;
    }
    if (request.path == "/ssf/stream") {
      std::lock_guard<std::mutex> lock(mu_);
      if (request.method == "POST") {
        Json body = iya::saml::parse_json(request.body);
        const Json* requested = body.find("events_requested");
        stream_ = "{\"stream_id\":\"s1\",\"iss\":\"" + base + "\",\"aud\":\"my-app\",\"delivery\":{\"method\":\"urn:ietf:rfc:8936\",\"endpoint_url\":\"" +
                  base + "/ssf/poll\"},\"events_requested\":" + (requested ? iya::saml::json_dump(*requested) : std::string("[]")) + "}";
        reply.status = 201;
        reply.body = stream_;
      } else {
        reply.body = stream_.empty() ? "[]" : "[" + stream_ + "]";
      }
      return reply;
    }
    if (request.path == "/ssf/poll") {
      polls_++;
      Json body = iya::saml::parse_json(request.body);
      std::lock_guard<std::mutex> lock(mu_);
      if (const Json* ack = body.find("ack"); ack && ack->type == Json::Type::Array) {
        for (const Json& item : ack->items) {
          acked_.insert(item.text);
          for (auto it = sets_.begin(); it != sets_.end(); ++it) {
            if (it->first == item.text) {
              sets_.erase(it);
              break;
            }
          }
        }
      }
      std::string sets;
      for (const auto& item : sets_) {
        if (!sets.empty()) sets += ",";
        sets += "\"" + item.first + "\":\"" + item.second + "\"";
      }
      reply.body = repeat_poll_ ? "{\"sets\":{},\"sets\":{" + sets + "},\"moreAvailable\":false}"
                                : "{\"sets\":{" + sets + "},\"moreAvailable\":false}";
      return reply;
    }
    if (request.path == "/ssf/subjects/add" || request.path == "/ssf/subjects/remove") {
      Json body = iya::saml::parse_json(request.body);
      const Json* subject = body.find("subject");
      SubjectOp op;
      op.add = request.path == "/ssf/subjects/add";
      op.format = subject ? subject->str_or("format") : "";
      op.value = subject ? (op.format == "email" ? subject->str_or("email") : op.format == "opaque" ? subject->str_or("id") : subject->str_or("sub")) : "";
      std::lock_guard<std::mutex> lock(mu_);
      ops_.push_back(op);
      reply.status = 204;
      return reply;
    }
    reply.status = 404;
    reply.body = "{}";
    return reply;
  }

  EVP_PKEY* key_;
  std::string jwk_;
  std::mutex mu_;
  std::condition_variable cv_;
  std::atomic<bool> repeat_{false};
  std::atomic<bool> repeat_poll_{false};
  bool hold_ = false;
  bool entered_ = false;
  bool released_ = false;
  std::string stream_;
  std::vector<std::pair<std::string, std::string>> sets_;
  std::set<std::string> acked_;
  std::vector<SubjectOp> ops_;
  std::atomic<int> polls_{0};
  Stub stub_;  // last: destroyed first, so no handler runs on a destroyed member
};

iya::saml::SamlLogin login_of(const std::string& person, const std::string& idp_session) {
  iya::saml::SamlLogin login;
  login.name_id = person;
  login.name_id_format = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";
  login.session_index = idp_session;
  login.attributes[iya::saml::kDefaultSubject] = {person};
  return login;
}

// Log lines and ended sessions, recorded with the time they arrived.
struct Record {
  std::mutex mu;
  std::vector<std::string> lines;
  std::vector<std::string> ended;
  std::atomic<bool> stopped{false};
  std::atomic<int> after_stop{0};
};

iya::saml::ReceiverOptions options_for(Transmitter& tx, Record& record, int poll_ms) {
  iya::saml::ReceiverOptions options;
  options.transmitter = tx.url();
  options.poll_interval_ms = poll_ms;
  options.on_end_sessions = [&record](const std::vector<std::string>& ids, iya::saml::SignalEvent&) {
    if (record.stopped) record.after_stop++;
    std::lock_guard<std::mutex> lock(record.mu);
    record.ended.insert(record.ended.end(), ids.begin(), ids.end());
  };
  options.log = [&record](const std::string& level, const std::string& message) {
    if (record.stopped) record.after_stop++;
    std::lock_guard<std::mutex> lock(record.mu);
    record.lines.push_back(level + ": " + message);
  };
  return options;
}

// ---------------------------------------------------------------------------
// Cases.
// ---------------------------------------------------------------------------

// Each round tracks one session for each of kPeople people and sends the Add
// Subject calls. Then thread A untracks that session while thread B tracks a
// second one for the same person, person by person, the two threads meeting
// before each person. The person still has a session, so the last call the
// transmitter received about them must be Add. Untracking the second session
// must then leave Remove.
void test_subject_order() {
  Transmitter tx;
  Record record;
  auto receiver = iya::saml::SignalsReceiver::create(options_for(tx, record, 60000));
  receiver.start();
  const int kPeople = 64;
  const int kRounds = 60;
  int wrong = 0;
  for (int round = 0; round < kRounds && wrong == 0; round++) {
    std::vector<std::string> people;
    for (int i = 0; i < kPeople; i++) people.push_back("urn:uuid:r" + std::to_string(round) + "-p" + std::to_string(i));
    for (int i = 0; i < kPeople; i++) receiver.track("r" + std::to_string(round) + "-first-" + std::to_string(i), login_of(people[i], "IDP"));
    receiver.poll_once();
    std::atomic<int> a_at{-1};
    std::atomic<int> b_at{-1};
    Barrier start(2);
    std::thread a([&] {
      start.wait();
      for (int i = 0; i < kPeople; i++) {
        a_at = i;
        while (b_at.load() < i) std::this_thread::yield();
        receiver.untrack("r" + std::to_string(round) + "-first-" + std::to_string(i));
      }
    });
    std::thread b([&] {
      start.wait();
      for (int i = 0; i < kPeople; i++) {
        b_at = i;
        while (a_at.load() < i) std::this_thread::yield();
        receiver.track("r" + std::to_string(round) + "-second-" + std::to_string(i), login_of(people[i], "IDP"));
      }
    });
    a.join();
    b.join();
    receiver.poll_once();
    for (int i = 0; i < kPeople; i++) {
      if (tx.last_op(people[i]) != "add") wrong++;
    }
    expect(wrong == 0, "round " + std::to_string(round) + ": " + std::to_string(wrong) +
                           " people still signed in whose last Subject call was Remove");
    for (int i = 0; i < kPeople; i++) receiver.untrack("r" + std::to_string(round) + "-second-" + std::to_string(i));
    receiver.poll_once();
    int kept = 0;
    for (int i = 0; i < kPeople; i++) {
      if (tx.last_op(people[i]) != "remove") kept++;
    }
    expect(kept == 0, "round " + std::to_string(round) + ": " + std::to_string(kept) + " people signed out whose last Subject call was Add");
  }
  receiver.stop();
}

// stop() while start() is still talking to the transmitter. stop must win:
// start fails, and once stop has returned the receiver polls nothing and
// calls no callback.
void test_stop_during_start() {
  const int kRounds = 5;
  for (int round = 0; round < kRounds; round++) {
    Transmitter tx;
    Record record;
    auto receiver = iya::saml::SignalsReceiver::create(options_for(tx, record, 20));
    tx.hold_discovery();
    std::atomic<bool> start_done{false};
    std::string start_error;
    std::thread starter([&] {
      try {
        receiver.start();
      } catch (const std::exception& ex) {
        start_error = ex.what();
      }
      start_done = true;
    });
    expect(tx.wait_entered(10), "start reached the transmitter");
    std::atomic<bool> stop_done{false};
    std::thread stopper([&] {
      receiver.stop();
      record.stopped = true;
      stop_done = true;
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    expect(!stop_done, "stop waits for the start it overtook");
    tx.release();
    stopper.join();
    starter.join();
    expect(start_done, "start returned");
    expect(start_error.find("stop() was called while the receiver was starting") != std::string::npos,
           "start reports that it was stopped (got \"" + start_error + "\")");
    int polls = tx.polls();
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    expect(tx.polls() == polls, "round " + std::to_string(round) + ": the receiver kept polling after stop returned (" + std::to_string(polls) +
                                    " then " + std::to_string(tx.polls()) + ")");
    expect(record.after_stop == 0, "round " + std::to_string(round) + ": a callback ran after stop returned");
    // And it can be started again afterwards.
    record.stopped = false;
    receiver.start();
    expect(!receiver.stream_id().empty(), "started again");
    receiver.stop();
  }
}

// poll_once on several threads while the receiver is stopped and started, and
// nothing polls once the last stop returned.
void test_poll_versus_stop() {
  Transmitter tx;
  Record record;
  auto receiver = iya::saml::SignalsReceiver::create(options_for(tx, record, 5));
  receiver.start();
  std::atomic<bool> done{false};
  std::atomic<int> polled{0};
  Barrier start(5);
  std::vector<std::thread> pollers;
  for (int i = 0; i < 4; i++) {
    pollers.emplace_back([&] {
      start.wait();
      while (!done) {
        try {
          receiver.poll_once();
          polled++;
        } catch (const std::exception&) {
        }
      }
    });
  }
  start.wait();
  for (int i = 0; i < 20; i++) {
    receiver.stop();
    receiver.start();
  }
  receiver.stop();
  done = true;
  for (auto& poller : pollers) poller.join();
  record.stopped = true;
  int polls = tx.polls();
  std::this_thread::sleep_for(std::chrono::milliseconds(200));
  expect(polled > 0, "the pollers polled");
  expect(tx.polls() == polls, "nothing polls after the last stop");
  expect(record.after_stop == 0, "no callback after the last stop");
}

// A and B are signed in (A twice). A session-revoked naming one of A's IdP
// sessions ends that session only; an account-disabled naming A ends A's
// other session; B is never touched. Meanwhile other people sign in and out
// on four threads.
void test_revoked_one_person() {
  const int kRounds = 10;
  for (int round = 0; round < kRounds; round++) {
    Transmitter tx;
    Record record;
    // Subject calls are test_subject_order's business; here they would only
    // queue up behind the other threads' sign-ins.
    iya::saml::ReceiverOptions options = options_for(tx, record, 60000);
    options.add_subjects = false;
    auto receiver = iya::saml::SignalsReceiver::create(std::move(options));
    receiver.start();
    receiver.track("A-1", login_of("urn:uuid:alice", "IDP-A1"));
    receiver.track("A-2", login_of("urn:uuid:alice", "IDP-A2"));
    receiver.track("B-1", login_of("urn:uuid:bob", "IDP-B1"));
    std::atomic<bool> done{false};
    Barrier start(5);
    std::vector<std::thread> others;
    for (int t = 0; t < 4; t++) {
      others.emplace_back([&, t] {
        start.wait();
        for (int i = 0; !done; i++) {
          std::string id = "O-" + std::to_string(t) + "-" + std::to_string(i);
          receiver.track(id, login_of("urn:uuid:other" + std::to_string(t), "IDP-O"));
          receiver.untrack(id);
        }
      });
    }
    start.wait();
    std::string complex_a1 = "{\"format\":\"complex\",\"user\":{\"format\":\"iss_sub\",\"iss\":\"" + tx.url() +
                             "\",\"sub\":\"urn:uuid:alice\"},\"session\":{\"format\":\"opaque\",\"id\":\"IDP-A1\"}}";
    std::string revoked = tx.put_set(iya::saml::event_uri("session_revoked"), complex_a1);
    receiver.poll_once();
    {
      std::lock_guard<std::mutex> lock(record.mu);
      expect(record.ended == std::vector<std::string>{"A-1"}, "session-revoked ended A-1 only");
    }
    std::string person_a = "{\"format\":\"iss_sub\",\"iss\":\"" + tx.url() + "\",\"sub\":\"urn:uuid:alice\"}";
    tx.put_set(iya::saml::event_uri("account_disabled"), person_a);
    receiver.poll_once();
    receiver.poll_once();
    done = true;
    for (auto& other : others) other.join();
    {
      std::lock_guard<std::mutex> lock(record.mu);
      expect(record.ended == (std::vector<std::string>{"A-1", "A-2"}), "account-disabled ended A's other session");
    }
    expect(tx.acked(revoked), "the session-revoked SET was acknowledged");
    expect(receiver.sessions().contains("B-1"), "B is still signed in");
    expect(!receiver.sessions().contains("A-1") && !receiver.sessions().contains("A-2"), "A is not");
    expect(receiver.sessions_for_person("urn:uuid:bob") == std::vector<std::string>{"B-1"}, "B's session is B's");
    receiver.stop();
    if (g_failed) return;
  }
}

// An account-wide event whose subject is complex {user, session} ends every
// session of the user, and one naming only a session ends every session of
// that session's person; B is never touched.
void test_account_event_complex() {
  for (const char* event : {"account_disabled", "credential_compromise", "sessions_revoked"}) {
    for (int only_session = 0; only_session < 2; only_session++) {
      Transmitter tx;
      Record record;
      iya::saml::ReceiverOptions options = options_for(tx, record, 60000);
      options.add_subjects = false;
      auto receiver = iya::saml::SignalsReceiver::create(std::move(options));
      receiver.start();
      receiver.track("A-1", login_of("urn:uuid:alice", "IDP-A1"));
      receiver.track("A-2", login_of("urn:uuid:alice", "IDP-A2"));
      receiver.track("B-1", login_of("urn:uuid:bob", "IDP-B1"));
      std::string user = "\"user\":{\"format\":\"iss_sub\",\"iss\":\"" + tx.url() + "\",\"sub\":\"urn:uuid:alice\"},";
      std::string subject = "{\"format\":\"complex\"," + (only_session ? std::string() : user) +
                            "\"session\":{\"format\":\"opaque\",\"id\":\"IDP-A1\"}}";
      std::string jti = tx.put_set(iya::saml::event_uri(event), subject);
      receiver.poll_once();
      receiver.poll_once();
      {
        std::lock_guard<std::mutex> lock(record.mu);
        std::vector<std::string> ended = record.ended;
        std::sort(ended.begin(), ended.end());
        expect(ended == (std::vector<std::string>{"A-1", "A-2"}),
               std::string(event) + (only_session ? " naming a session" : " with a complex subject") +
                   " ended every session of the person");
      }
      expect(tx.acked(jti), "the SET was acknowledged");
      expect(receiver.sessions().contains("B-1"), "B is still signed in");
      receiver.stop();
      if (g_failed) return;
    }
  }
}

// A SET that arrives late ends only the sessions that began at or before its
// iat plus 60 s: a sign-in made after it stays.
void test_late_set_keeps_later_sign_in() {
  Transmitter tx;
  Record record;
  iya::saml::ReceiverOptions options = options_for(tx, record, 60000);
  options.add_subjects = false;
  auto receiver = iya::saml::SignalsReceiver::create(std::move(options));
  receiver.start();
  receiver.track("L-1", login_of("urn:uuid:lena", "IDP-L1"));
  std::string person = "{\"format\":\"iss_sub\",\"iss\":\"" + tx.url() + "\",\"sub\":\"urn:uuid:lena\"}";
  std::string late = tx.put_set(iya::saml::event_uri("account_disabled"), person, -120);
  receiver.poll_once();
  receiver.poll_once();
  expect(tx.acked(late), "the late SET was acknowledged");
  expect(receiver.sessions().contains("L-1"), "a sign-in after a late SET's iat stays");
  std::string now = tx.put_set(iya::saml::event_uri("account_disabled"), person);
  receiver.poll_once();
  receiver.poll_once();
  expect(tx.acked(now), "the SET was acknowledged");
  expect(!receiver.sessions().contains("L-1"), "a SET issued after the sign-in ends it");
  receiver.stop();
}

// One index, eight threads: each adds its own sessions, finds them, takes some
// and removes others, while all the threads search. Nothing is lost or crossed.
void test_session_index() {
  iya::saml::SessionIndex index(1000000);
  const int kThreads = 8;
  const int kEach = 400;
  Barrier start(kThreads);
  std::atomic<int> wrong{0};
  std::vector<std::thread> threads;
  for (int t = 0; t < kThreads; t++) {
    threads.emplace_back([&, t] {
      std::string person = "urn:uuid:user" + std::to_string(t);
      std::string email = "user" + std::to_string(t) + "@example.com";
      start.wait();
      for (int i = 0; i < kEach; i++) {
        iya::saml::SessionRecord record;
        record.local_id = "t" + std::to_string(t) + "-" + std::to_string(i);
        record.person = person;
        record.email = email;
        record.idp_session = "IDP-" + std::to_string(t);
        index.add(record);
        if (!index.contains(record.local_id)) wrong++;
        if (i % 4 == 1) {
          auto taken = index.take(record.local_id);
          if (!taken || taken->person != person) wrong++;
        } else if (i % 4 == 2) {
          index.remove(record.local_id);
        }
        for (const std::string& id : index.by_email(email)) {
          if (id.compare(0, std::to_string(t).size() + 2, "t" + std::to_string(t) + "-") != 0) wrong++;
        }
      }
    });
  }
  for (auto& thread : threads) thread.join();
  expect(wrong == 0, std::to_string(wrong.load()) + " lookups were wrong");
  for (int t = 0; t < kThreads; t++) {
    auto mine = index.by_person("urn:uuid:user" + std::to_string(t));
    expect(static_cast<int>(mine.size()) == kEach / 2, "user " + std::to_string(t) + " keeps " + std::to_string(kEach / 2) + " sessions, has " +
                                                         std::to_string(mine.size()));
    for (const std::string& id : index.by_idp_session("IDP-" + std::to_string(t))) {
      expect(id.compare(0, std::to_string(t).size() + 2, "t" + std::to_string(t) + "-") == 0, "IdP session index crossed users");
    }
  }
}

// docs/token-cache.md: the envelope, the replay cache's hashed keys, the
// index's lifetimes, redaction and the hardening helper.
void tc_envelope() {
  using namespace iya::saml::tokencache;
  SecretKey key = SecretKey::Random();
  SecretKey other = SecretKey::Random();
  std::string a = Seal(key, "memory", "saml-session", "slot-1", "secret");
  std::string b = Seal(key, "memory", "saml-session", "slot-1", "secret");
  expect(a != b, "two seals of one value differ");
  expect(a.find("secret") == std::string::npos, "the envelope does not carry the value");
  std::string out;
  expect(Open(key, "saml-session", "slot-1", a, out) && out == "secret", "the envelope opens");
  expect(!Open(key, "saml-session", "slot-2", a, out), "not under another slot");
  expect(!Open(key, "saml-replay", "slot-1", a, out), "not under another namespace");
  expect(!Open(other, "saml-session", "slot-1", a, out), "not under another key");
  std::string changed = a;
  changed[changed.size() - 4] = changed[changed.size() - 4] == 'A' ? 'B' : 'A';
  expect(!Open(key, "saml-session", "slot-1", changed, out), "a changed envelope does not open");
}

void tc_replay_cache() {
  iya::saml::ReplayCache cache(4);
  auto later = iya::saml::unix_ms(std::chrono::system_clock::now()) + 60000;
  cache.check_and_record("https://idp.example _a1", later);
  bool refused = false;
  try {
    cache.check_and_record("https://idp.example _a1", later);
  } catch (const iya::saml::Failure& failure) {
    refused = std::string(failure.kind) == "replay";
  }
  expect(refused, "the second use is a replay");
  cache.check_and_record("https://other.example _a1", later);
}

void tc_index_lifetimes() {
  iya::saml::SessionIndex index;
  iya::saml::SessionRecord record;
  record.local_id = "L-1";
  record.person = "urn:uuid:alice";
  record.email = "Alice@Example.com";
  record.idp_session = "IDP-1";
  index.add(record);
  expect(index.contains("L-1"), "found");
  expect(index.by_email("alice@example.com") == std::vector<std::string>{"L-1"}, "by email, folded");
  auto taken = index.take("L-1");
  expect(taken && taken->person == "urn:uuid:alice" && taken->idp_session == "IDP-1", "take gives the record back");
  expect(!index.contains("L-1"), "taken is gone");
  index.add(record);
  index.set_lifetimes(std::chrono::seconds(0), std::chrono::seconds(1));
  std::this_thread::sleep_for(std::chrono::milliseconds(1100));
  expect(!index.contains("L-1") && index.by_person("urn:uuid:alice").empty(), "past the absolute lifetime");
  index.set_lifetimes(std::chrono::seconds(0), std::chrono::seconds(0));
  index.add(record);
  expect(index.contains("L-1"), "both lifetimes off");
  // 18446744073709552 s is 2^64 ms and 384 ms: unclamped, the product
  // wraps to 384 ms, and the row would be gone after half a second.
  index.set_lifetimes(std::chrono::seconds(18446744073709552LL), std::chrono::seconds(18446744073709552LL));
  index.add(record);
  std::this_thread::sleep_for(std::chrono::milliseconds(600));
  expect(index.contains("L-1"), "a huge lifetime is clamped, not overflowed");
  bool refused = false;
  try {
    index.set_lifetimes(std::chrono::seconds(-1), std::chrono::seconds(0));
  } catch (const iya::saml::Failure&) {
    refused = true;
  }
  expect(refused && index.contains("L-1"), "a negative lifetime is refused and changes nothing");
  // An expired row of an IdP session names nobody: it adds no one's sessions.
  iya::saml::SessionIndex other(1000);
  iya::saml::SessionRecord old_row;
  old_row.local_id = "O-old";
  old_row.person = "urn:uuid:olga";
  old_row.idp_session = "IDP-O";
  other.add(old_row);
  other.set_lifetimes(std::chrono::seconds(0), std::chrono::seconds(1));
  std::this_thread::sleep_for(std::chrono::milliseconds(1100));
  other.set_lifetimes(std::chrono::seconds(0), std::chrono::seconds(0));
  iya::saml::SessionRecord fresh;
  fresh.local_id = "O-new";
  fresh.person = "urn:uuid:olga";
  other.add(fresh);
  other.set_lifetimes(std::chrono::seconds(0), std::chrono::seconds(1));
  expect(other.by_account_of_idp_session("IDP-O").empty(), "an expired row adds no one's sessions");
}

void tc_redaction() {
  iya::saml::KeyPair pair;
  pair.private_key_pem = "-----BEGIN PRIVATE KEY-----\nsecretbytes\n-----END PRIVATE KEY-----\n";
  pair.fingerprint_sha256 = "ab:cd";
  std::ostringstream out;
  out << pair;
  expect(out.str().find("secretbytes") == std::string::npos && out.str().find("<redacted>") != std::string::npos, "the key is redacted");
}

void tc_hardening() {
  iya::saml::harden_process(iya::saml::kHardenNoCoreFiles);
}

// Eight threads add, look up and end sessions of their own people for ten
// rounds started together; a person's lookup never names another's session.
void tc_concurrency_sealed_index() {
  for (int round = 0; round < 10 && !g_failed; round++) {
    iya::saml::SessionIndex index;
    const int kThreads = 8;
    Barrier start(kThreads);
    std::atomic<int> wrong{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; t++) {
      threads.emplace_back([&, t] {
        std::string me = "p" + std::to_string(t);
        start.wait();
        for (int i = 0; i < 50; i++) {
          iya::saml::SessionRecord record;
          record.local_id = me + "-" + std::to_string(i);
          record.person = me;
          record.idp_session = me + "-idp";
          index.add(record);
          for (const std::string& id : index.by_idp_session(me + "-idp")) {
            if (id.compare(0, me.size() + 1, me + "-") != 0) wrong++;
          }
          if (i % 2) index.remove(record.local_id);
        }
      });
    }
    for (auto& thread : threads) thread.join();
    expect(wrong == 0, "a lookup named another person's session");
    for (int t = 0; t < kThreads; t++) {
      expect(index.by_person("p" + std::to_string(t)).size() == 25, "each person keeps 25 sessions");
    }
  }
}

}  // namespace

// A transmitter answer that names a member twice is refused: start() fails
// on such a discovery document, and succeeds on the same document without the
// repeat.
void test_repeated_member_refused() {
  Transmitter tx;
  Record record;
  {
    auto receiver = iya::saml::SignalsReceiver::create(options_for(tx, record, 60000));
    receiver.start();
    expect(!receiver.stream_id().empty(), "start succeeds on a discovery document without a repeated member");
    receiver.stop();
  }
  tx.repeat_in_discovery();
  auto receiver = iya::saml::SignalsReceiver::create(options_for(tx, record, 60000));
  std::string error;
  try {
    receiver.start();
  } catch (const std::exception& ex) {
    error = ex.what();
  }
  expect(!error.empty(), "start accepted a discovery document that names jwks_uri twice");
  receiver.stop();
}

// A 200 poll answer that is not a usable JSON object is logged, and no SET in
// it is handled.
void test_unusable_poll_answer_is_logged() {
  Transmitter tx;
  Record record;
  iya::saml::ReceiverOptions options = options_for(tx, record, 60000);
  options.add_subjects = false;
  auto receiver = iya::saml::SignalsReceiver::create(std::move(options));
  receiver.start();
  receiver.track("A-1", login_of("urn:uuid:alice", "IDP-A1"));
  tx.repeat_in_poll();
  std::string complex_a1 = "{\"format\":\"complex\",\"user\":{\"format\":\"iss_sub\",\"iss\":\"" + tx.url() +
                           "\",\"sub\":\"urn:uuid:alice\"},\"session\":{\"format\":\"opaque\",\"id\":\"IDP-A1\"}}";
  tx.put_set(iya::saml::event_uri("session_revoked"), complex_a1);
  receiver.poll_once();
  receiver.stop();
  std::lock_guard<std::mutex> lock(record.mu);
  expect(record.ended.empty(), "a SET in a poll answer that names sets twice was handled");
  bool logged = false;
  for (const auto& line : record.lines) {
    if (line.find("not a usable JSON object") == std::string::npos) continue;
    logged = true;
    // Nothing of the body is in the line: not its members, not the SET.
    for (const char* part : {"sets", "moreAvailable", "eyJ", "alice", "{", "\""}) {
      expect(line.find(part) == std::string::npos, std::string("the log line carries part of the poll body (") + part + "): " + line);
    }
    expect(line.find("not JSON") != std::string::npos && line.find(" bytes)") != std::string::npos,
           "the log line does not name the body's kind and length: " + line);
  }
  expect(logged, "the unusable poll answer was not logged");
}

int main(int argc, char** argv) {
  if (argc < 2) {
    std::cerr << "case name required\n";
    return 2;
  }
  std::string name = argv[1];
  try {
    if (name == "concurrency_ssf_subject_order") test_subject_order();
    else if (name == "concurrency_ssf_stop_during_start") test_stop_during_start();
    else if (name == "concurrency_ssf_poll_versus_stop") test_poll_versus_stop();
    else if (name == "concurrency_ssf_revoked_one_person") test_revoked_one_person();
    else if (name == "concurrency_ssf_account_event_complex") test_account_event_complex();
    else if (name == "concurrency_session_index") test_session_index();
    else if (name == "tc_envelope") tc_envelope();
    else if (name == "tc_replay_cache") tc_replay_cache();
    else if (name == "tc_index_lifetimes") tc_index_lifetimes();
    else if (name == "tc_redaction") tc_redaction();
    else if (name == "tc_hardening") tc_hardening();
    else if (name == "tc_concurrency_sealed_index") tc_concurrency_sealed_index();
    else if (name == "ssf_late_set_keeps_later_sign_in") test_late_set_keeps_later_sign_in();
    else if (name == "ssf_repeated_member_refused") test_repeated_member_refused();
    else if (name == "ssf_unusable_poll_answer_is_logged") test_unusable_poll_answer_is_logged();
    else {
      std::cerr << "unknown case " << name << "\n";
      return 2;
    }
  } catch (const std::exception& ex) {
    std::cerr << "FAIL threw: " << ex.what() << "\n";
    return 1;
  }
  if (g_failed) return 1;
  std::cout << name << ": ok\n";
  return 0;
}
