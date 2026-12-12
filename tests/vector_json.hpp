// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// A small JSON reader for the signature interop fixtures in tests/vectors. It is
// test code: it keeps every value's source text, so a fixture's "jwks" can be
// handed to the library exactly as it was written.

#pragma once

#include <cstdlib>
#include <fstream>
#include <map>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace vectors {

struct Value {
  enum Kind { Null, Bool, Number, String, Array, Object } kind = Null;
  std::string text;  // the decoded string, or the literal of a number or boolean
  std::string raw;   // the value's source text
  std::vector<Value> items;
  std::vector<std::pair<std::string, Value>> members;

  const Value* get(const std::string& name) const {
    for (const auto& member : members)
      if (member.first == name) return &member.second;
    return nullptr;
  }
  std::string str(const std::string& name) const {
    const Value* value = get(name);
    return value && value->kind == String ? value->text : std::string();
  }
};

class Reader {
 public:
  explicit Reader(const std::string& text) : s_(text) {}

  Value parse() {
    Value value = parse_value();
    skip();
    if (i_ != s_.size()) throw std::runtime_error("trailing text in fixture JSON");
    return value;
  }

 private:
  const std::string& s_;
  size_t i_ = 0;

  void skip() {
    while (i_ < s_.size() && (s_[i_] == ' ' || s_[i_] == '\n' || s_[i_] == '\r' || s_[i_] == '\t')) i_++;
  }
  [[noreturn]] void bad() { throw std::runtime_error("malformed fixture JSON at " + std::to_string(i_)); }

  static void put_utf8(std::string& out, unsigned long cp) {
    if (cp < 0x80) {
      out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800) {
      out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp < 0x10000) {
      out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
      out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
  }

  unsigned long hex4() {
    if (i_ + 4 > s_.size()) bad();
    unsigned long cp = std::strtoul(s_.substr(i_, 4).c_str(), nullptr, 16);
    i_ += 4;
    return cp;
  }

  std::string parse_string() {
    if (s_[i_] != '"') bad();
    i_++;
    std::string out;
    while (i_ < s_.size() && s_[i_] != '"') {
      char c = s_[i_++];
      if (c != '\\') {
        out.push_back(c);
        continue;
      }
      if (i_ >= s_.size()) bad();
      char e = s_[i_++];
      switch (e) {
        case '"': out.push_back('"'); break;
        case '\\': out.push_back('\\'); break;
        case '/': out.push_back('/'); break;
        case 'b': out.push_back('\b'); break;
        case 'f': out.push_back('\f'); break;
        case 'n': out.push_back('\n'); break;
        case 'r': out.push_back('\r'); break;
        case 't': out.push_back('\t'); break;
        case 'u': {
          unsigned long cp = hex4();
          if (cp >= 0xD800 && cp < 0xDC00 && i_ + 6 <= s_.size() && s_[i_] == '\\' && s_[i_ + 1] == 'u') {
            i_ += 2;
            unsigned long low = hex4();
            cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
          }
          put_utf8(out, cp);
          break;
        }
        default: bad();
      }
    }
    if (i_ >= s_.size()) bad();
    i_++;
    return out;
  }

  Value parse_value() {
    skip();
    if (i_ >= s_.size()) bad();
    size_t start = i_;
    Value value;
    char c = s_[i_];
    if (c == '{') {
      value.kind = Value::Object;
      i_++;
      skip();
      if (s_[i_] == '}') {
        i_++;
      } else {
        for (;;) {
          skip();
          std::string name = parse_string();
          skip();
          if (s_[i_++] != ':') bad();
          value.members.emplace_back(name, parse_value());
          skip();
          if (s_[i_] == ',') {
            i_++;
            continue;
          }
          if (s_[i_++] != '}') bad();
          break;
        }
      }
    } else if (c == '[') {
      value.kind = Value::Array;
      i_++;
      skip();
      if (s_[i_] == ']') {
        i_++;
      } else {
        for (;;) {
          value.items.push_back(parse_value());
          skip();
          if (s_[i_] == ',') {
            i_++;
            continue;
          }
          if (s_[i_++] != ']') bad();
          break;
        }
      }
    } else if (c == '"') {
      value.kind = Value::String;
      value.text = parse_string();
    } else if (s_.compare(i_, 4, "true") == 0 || s_.compare(i_, 5, "false") == 0) {
      value.kind = Value::Bool;
      value.text = s_[i_] == 't' ? "true" : "false";
      i_ += value.text.size();
    } else if (s_.compare(i_, 4, "null") == 0) {
      i_ += 4;
    } else {
      value.kind = Value::Number;
      while (i_ < s_.size() && std::string("+-0123456789.eE").find(s_[i_]) != std::string::npos) i_++;
      if (i_ == start) bad();
      value.text = s_.substr(start, i_ - start);
    }
    value.raw = s_.substr(start, i_ - start);
    return value;
  }
};

inline std::string read_file(const std::string& path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) throw std::runtime_error("cannot read " + path);
  std::ostringstream out;
  out << in.rdbuf();
  return out.str();
}

inline Value load(const std::string& path) { return Reader(read_file(path)).parse(); }

// One fixture named by tests/vectors/index.json, loaded.
struct Vector {
  std::string file;
  std::string kind;  // "jws" or "xml"
  std::string alg;   // the JWS alg or the XML method name
  std::string variant;
  std::string expect;  // "valid" or "invalid"
  std::string kase;
  Value body;
};

inline std::vector<Vector> load_all(const std::string& dir) {
  Value index = load(dir + "/index.json");
  const Value* list = index.get("vectors");
  if (!list || list->kind != Value::Array) throw std::runtime_error("index.json lists no vectors");
  std::vector<Vector> out;
  for (const auto& entry : list->items) {
    Vector vector;
    vector.file = entry.str("file");
    vector.kind = entry.str("kind");
    vector.alg = vector.kind == "xml" ? entry.str("method") : entry.str("alg");
    vector.variant = entry.str("variant");
    vector.expect = entry.str("expect");
    vector.kase = entry.str("case");
    vector.body = load(dir + "/" + vector.file);
    out.push_back(std::move(vector));
  }
  return out;
}

}  // namespace vectors
