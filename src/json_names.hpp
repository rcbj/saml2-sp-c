// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// Whether a JSON text names a member twice in one object (RFC 8259 section 4
// leaves it to the reader; RFC 7515 section 5.2 and RFC 7519 section 4 say a
// JOSE header or claim set with a duplicate name is to be refused or read
// strictly). libjwt refuses one on the standard rows; this is the same
// refusal on every row, run over the header and the payload before either
// provider is asked. Names are compared after their escapes are decoded, so
// "a" and "\u0061" are the same name. A text this scan cannot read (not
// well-formed, nested more than 64 levels, an unpaired surrogate) answers
// true, so it is refused. The library's own parser refuses a member named
// twice as well; this check runs over the raw text so that both agree.

#pragma once

#include <cstddef>
#include <set>
#include <string>

namespace iya::saml::json_names {
namespace detail {

struct Scan {
  const std::string& s;
  size_t i = 0;
  bool dup = false;
  bool bad = false;
};

inline void ws(Scan& sc) {
  while (sc.i < sc.s.size() && (sc.s[sc.i] == ' ' || sc.s[sc.i] == '\t' || sc.s[sc.i] == '\n' || sc.s[sc.i] == '\r'))
    sc.i++;
}

inline int hex4(Scan& sc) {
  if (sc.i + 4 > sc.s.size()) return -1;
  int v = 0;
  for (int k = 0; k < 4; k++) {
    char c = sc.s[sc.i++];
    v <<= 4;
    if (c >= '0' && c <= '9') v |= c - '0';
    else if (c >= 'a' && c <= 'f') v |= c - 'a' + 10;
    else if (c >= 'A' && c <= 'F') v |= c - 'A' + 10;
    else return -1;
  }
  return v;
}

inline void utf8(std::string& out, unsigned long cp) {
  if (cp < 0x80) {
    out += static_cast<char>(cp);
  } else if (cp < 0x800) {
    out += static_cast<char>(0xC0 | (cp >> 6));
    out += static_cast<char>(0x80 | (cp & 0x3F));
  } else if (cp < 0x10000) {
    out += static_cast<char>(0xE0 | (cp >> 12));
    out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
    out += static_cast<char>(0x80 | (cp & 0x3F));
  } else {
    out += static_cast<char>(0xF0 | (cp >> 18));
    out += static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
    out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
    out += static_cast<char>(0x80 | (cp & 0x3F));
  }
}

// A string at s[i] == '"', its decoded text into out.
inline bool string(Scan& sc, std::string& out) {
  sc.i++;
  while (sc.i < sc.s.size()) {
    char c = sc.s[sc.i++];
    if (c == '"') return true;
    if (c != '\\') {
      out += c;
      continue;
    }
    if (sc.i >= sc.s.size()) return false;
    char e = sc.s[sc.i++];
    switch (e) {
      case '"': out += '"'; break;
      case '\\': out += '\\'; break;
      case '/': out += '/'; break;
      case 'b': out += '\b'; break;
      case 'f': out += '\f'; break;
      case 'n': out += '\n'; break;
      case 'r': out += '\r'; break;
      case 't': out += '\t'; break;
      case 'u': {
        int hi = hex4(sc);
        if (hi < 0) return false;
        unsigned long cp = static_cast<unsigned long>(hi);
        // A surrogate pair is one code point; a surrogate on its own is not
        // a character, and the text is refused.
        if (hi >= 0xD800 && hi <= 0xDBFF) {
          if (sc.i + 6 > sc.s.size() || sc.s[sc.i] != '\\' || sc.s[sc.i + 1] != 'u') return false;
          sc.i += 2;
          int lo = hex4(sc);
          if (lo < 0xDC00 || lo > 0xDFFF) return false;
          cp = 0x10000 + ((static_cast<unsigned long>(hi) - 0xD800) << 10) + (static_cast<unsigned long>(lo) - 0xDC00);
        } else if (hi >= 0xDC00 && hi <= 0xDFFF) {
          return false;
        }
        utf8(out, cp);
        break;
      }
      default: return false;
    }
  }
  return false;
}

inline void value(Scan& sc, int depth) {
  if (sc.bad || sc.dup) return;
  if (depth > 64) {
    sc.bad = true;
    return;
  }
  ws(sc);
  if (sc.i >= sc.s.size()) {
    sc.bad = true;
    return;
  }
  char c = sc.s[sc.i];
  if (c == '{') {
    sc.i++;
    std::set<std::string> names;
    ws(sc);
    if (sc.i < sc.s.size() && sc.s[sc.i] == '}') {
      sc.i++;
      return;
    }
    while (!sc.bad && !sc.dup) {
      ws(sc);
      std::string name;
      if (sc.i >= sc.s.size() || sc.s[sc.i] != '"' || !string(sc, name)) {
        sc.bad = true;
        return;
      }
      if (!names.insert(name).second) {
        sc.dup = true;
        return;
      }
      ws(sc);
      if (sc.i >= sc.s.size() || sc.s[sc.i] != ':') {
        sc.bad = true;
        return;
      }
      sc.i++;
      value(sc, depth + 1);
      ws(sc);
      if (sc.i < sc.s.size() && sc.s[sc.i] == ',') {
        sc.i++;
        continue;
      }
      if (sc.i < sc.s.size() && sc.s[sc.i] == '}') {
        sc.i++;
        return;
      }
      sc.bad = true;
    }
    return;
  }
  if (c == '[') {
    sc.i++;
    ws(sc);
    if (sc.i < sc.s.size() && sc.s[sc.i] == ']') {
      sc.i++;
      return;
    }
    while (!sc.bad && !sc.dup) {
      value(sc, depth + 1);
      ws(sc);
      if (sc.i < sc.s.size() && sc.s[sc.i] == ',') {
        sc.i++;
        continue;
      }
      if (sc.i < sc.s.size() && sc.s[sc.i] == ']') {
        sc.i++;
        return;
      }
      sc.bad = true;
    }
    return;
  }
  if (c == '"') {
    std::string ignored;
    if (!string(sc, ignored)) sc.bad = true;
    return;
  }
  size_t start = sc.i;
  while (sc.i < sc.s.size() && sc.s[sc.i] != ',' && sc.s[sc.i] != '}' && sc.s[sc.i] != ']' && sc.s[sc.i] != ' ' &&
         sc.s[sc.i] != '\t' && sc.s[sc.i] != '\n' && sc.s[sc.i] != '\r')
    sc.i++;
  if (sc.i == start) sc.bad = true;
}

}  // namespace detail

inline bool has_duplicate(const std::string& text) {
  detail::Scan sc{text};
  detail::value(sc, 0);
  // Fails closed: text this scan cannot read is treated as a duplicate, so
  // the caller refuses it whatever its own parser makes of it.
  return sc.dup || sc.bad;
}

}  // namespace iya::saml::json_names
