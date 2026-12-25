#pragma once

// Adds one unlock to an achievements.json text while leaving every other byte as it was.
// The file is shared with the Python Hub and other tools, so names, descriptions, progress and
// unknown fields must survive. No Windows or engine dependencies, so it can be tested directly.

#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace ach_core {

enum class JsonMergeResult {
    Merged,
    AlreadyEarned,
    Corrupt,
    TooDeep // may be valid, but nested deeper than this reader follows
};

namespace json_detail {

struct Member {
    std::string key;        // Raw text between the quotes; compare with DecodeString()
    size_t      valueBegin; // [valueBegin, valueEnd) in the scanned text
    size_t      valueEnd;
};

// One array item: [begin, end) in the scanned text.
struct Span {
    size_t begin;
    size_t end;
};

inline int HexValue(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// Reads the four digits at `pos`; -1 if they are not all hex digits.
inline int ReadHex4(const std::string& s, size_t pos) {
    if (pos + 4 > s.size()) return -1;
    int v = 0;
    for (size_t i = 0; i < 4; ++i) {
        const int d = HexValue(s[pos + i]);
        if (d < 0) return -1;
        v = v * 16 + d;
    }
    return v;
}

inline void AppendUtf8(std::string& out, unsigned cp) {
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

// Decodes the text between the quotes of a string that Scanner accepted, so "\u0041" equals "A".
inline std::string DecodeString(const std::string& raw) {
    std::string out;
    for (size_t i = 0; i < raw.size(); ++i) {
        if (raw[i] != '\\' || i + 1 >= raw.size()) {
            out.push_back(raw[i]);
            continue;
        }
        const char c = raw[++i];
        switch (c) {
            case 'b': out.push_back('\b'); break;
            case 'f': out.push_back('\f'); break;
            case 'n': out.push_back('\n'); break;
            case 'r': out.push_back('\r'); break;
            case 't': out.push_back('\t'); break;
            case 'u': {
                const int hi = ReadHex4(raw, i + 1);
                if (hi < 0) break;
                i += 4;
                unsigned cp = static_cast<unsigned>(hi);
                if (cp >= 0xD800 && cp < 0xDC00 && i + 2 < raw.size() && raw[i + 1] == '\\' && raw[i + 2] == 'u') {
                    const int lo = ReadHex4(raw, i + 3);
                    if (lo >= 0xDC00 && lo < 0xE000) {
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (static_cast<unsigned>(lo) - 0xDC00);
                        i += 6;
                    }
                }
                AppendUtf8(out, cp);
                break;
            }
            default: out.push_back(c); break; // quote, backslash, slash
        }
    }
    return out;
}

class Scanner {
public:
    Scanner(const std::string& text, size_t pos) : s_(text), p_(pos) {}

    size_t pos() const { return p_; }
    bool tooDeep() const { return tooDeep_; }

    void SkipWs() {
        while (p_ < s_.size() && (s_[p_] == ' ' || s_[p_] == '\t' || s_[p_] == '\r' || s_[p_] == '\n')) ++p_;
    }

    bool Object(std::vector<Member>* members, int depth) {
        if (!DepthOk(depth) || !Take('{')) return false;
        SkipWs();
        if (Take('}')) return true;
        for (;;) {
            SkipWs();
            const size_t keyBegin = p_;
            if (!String()) return false;
            const size_t keyEnd = p_;
            SkipWs();
            if (!Take(':')) return false;
            SkipWs();
            const size_t valueBegin = p_;
            if (!Value(depth + 1)) return false;
            if (members) {
                members->push_back({s_.substr(keyBegin + 1, keyEnd - keyBegin - 2), valueBegin, p_});
            }
            SkipWs();
            if (Take('}')) return true;
            if (!Take(',')) return false;
        }
    }

    bool Array(std::vector<Span>* items, int depth) {
        if (!DepthOk(depth) || !Take('[')) return false;
        SkipWs();
        if (Take(']')) return true;
        for (;;) {
            SkipWs();
            const size_t begin = p_;
            if (!Value(depth + 1)) return false;
            if (items) items->push_back({begin, p_});
            SkipWs();
            if (Take(']')) return true;
            if (!Take(',')) return false;
        }
    }

private:
    static constexpr int kMaxDepth = 32;

    bool DepthOk(int depth) {
        if (depth > kMaxDepth) tooDeep_ = true;
        return !tooDeep_;
    }

    bool Take(char c) {
        if (p_ >= s_.size() || s_[p_] != c) return false;
        ++p_;
        return true;
    }

    bool String() {
        if (!Take('"')) return false;
        while (p_ < s_.size()) {
            const unsigned char c = static_cast<unsigned char>(s_[p_++]);
            if (c == '"') return true;
            if (c < 0x20) return false;
            if (c == '\\') {
                if (p_ >= s_.size()) return false;
                const char e = s_[p_++];
                if (e == 'u') {
                    if (ReadHex4(s_, p_) < 0) return false;
                    p_ += 4;
                } else if (std::strchr("\"\\/bfnrt", e) == nullptr || e == '\0') {
                    return false;
                }
            }
        }
        return false;
    }

    bool Literal(const char* word) {
        const std::string w(word);
        if (s_.compare(p_, w.size(), w) != 0) return false;
        p_ += w.size();
        return true;
    }

    bool Number() {
        const size_t begin = p_;
        bool digit = false;
        while (p_ < s_.size()) {
            const char c = s_[p_];
            if (c >= '0' && c <= '9') digit = true;
            else if (c != '-' && c != '+' && c != '.' && c != 'e' && c != 'E') break;
            ++p_;
        }
        return digit && p_ > begin;
    }

    bool Value(int depth) {
        if (p_ >= s_.size()) return false;
        switch (s_[p_]) {
            case '{': return Object(nullptr, depth);
            case '[': return Array(nullptr, depth);
            case '"': return String();
            case 't': return Literal("true");
            case 'f': return Literal("false");
            case 'n': return Literal("null");
            default:  return Number();
        }
    }

    const std::string& s_;
    size_t             p_;
    bool               tooDeep_ = false;
};

// Same rule as GSESavesWriter._is_earned in core/gse_writer.py.
inline bool IsTruthy(const std::string& raw) {
    if (raw.empty()) return false;
    if (raw == "true") return true;
    if (raw.front() == '"') {
        std::string v;
        for (size_t i = 1; i + 1 < raw.size(); ++i) {
            const char c = raw[i];
            if (c != ' ') v.push_back((c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c);
        }
        return v == "1" || v == "true" || v == "yes";
    }
    if ((raw.front() >= '0' && raw.front() <= '9') || raw.front() == '-') {
        return std::strtod(raw.c_str(), nullptr) != 0.0;
    }
    return false;
}

} // namespace json_detail

// `escapedKey` must already be JSON-escaped. `out` is only set for `Merged`.
inline JsonMergeResult MergeUnlockIntoJson(
    const std::string& text,
    const std::string& escapedKey,
    long long unlockTs,
    std::string& out
) {
    using json_detail::Member;
    using json_detail::Scanner;

    std::string entry = "{\n    \"earned\": true,\n    \"earned_time\": " + std::to_string(unlockTs);
    const std::string entryEnd = "\n  }";

    Scanner root(text, 0);
    root.SkipWs();
    if (root.pos() == text.size()) {
        out = "{\n  \"" + escapedKey + "\": " + entry + entryEnd + "\n}\n";
        return JsonMergeResult::Merged;
    }

    const size_t rootBegin = root.pos();
    std::vector<Member> members;
    if (!root.Object(&members, 0)) return root.tooDeep() ? JsonMergeResult::TooDeep : JsonMergeResult::Corrupt;
    const size_t rootEnd = root.pos();
    root.SkipWs();
    if (root.pos() != text.size()) return JsonMergeResult::Corrupt;

    // Like other JSON readers, the last of several equal keys counts.
    const std::string wanted = json_detail::DecodeString(escapedKey);
    const Member* target = nullptr;
    for (const Member& m : members) {
        if (json_detail::DecodeString(m.key) == wanted) target = &m;
    }

    if (!target) {
        const std::string added = "\n  \"" + escapedKey + "\": " + entry + entryEnd;
        if (members.empty()) {
            out = text.substr(0, rootBegin) + "{" + added + "\n}" + text.substr(rootEnd);
        } else {
            const size_t at = members.back().valueEnd;
            out = text.substr(0, at) + "," + added + text.substr(at);
        }
        return JsonMergeResult::Merged;
    }

    if (text[target->valueBegin] == '{') {
        std::vector<Member> fields;
        Scanner old(text, target->valueBegin);
        if (!old.Object(&fields, 1)) return JsonMergeResult::Corrupt;
        bool earned = false;
        for (const Member& f : fields) {
            const std::string raw = text.substr(f.valueBegin, f.valueEnd - f.valueBegin);
            const std::string name = json_detail::DecodeString(f.key);
            if (name == "earned") {
                earned = json_detail::IsTruthy(raw);
            } else if (name != "earned_time") {
                entry += ",\n    \"" + f.key + "\": " + raw;
            }
        }
        if (earned) return JsonMergeResult::AlreadyEarned;
    }
    out = text.substr(0, target->valueBegin) + entry + entryEnd + text.substr(target->valueEnd);
    return JsonMergeResult::Merged;
}

struct GameIds {
    std::string steamAppId;
    std::string productId; // the first of the game's "uplay_ids"
    std::string keyPrefix;
};

// Finds a game in the text of games_db.json by its EXE name (without folder, any case). If the name is
// missing there or shared by several games, `productId` decides. Returns false rather than guess: a wrong
// game would put the player's achievements under another game.
inline bool FindGameInDb(const std::string& text, const std::string& exeName, const std::string& productId,
                         GameIds& out) {
    using json_detail::Member;
    using json_detail::Scanner;
    using json_detail::Span;

    const auto fold = [](std::string v) {
        for (char& c : v) {
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
        }
        return v;
    };
    const auto str = [&text](size_t begin, size_t end) {
        return (end - begin >= 2 && text[begin] == '"')
                   ? json_detail::DecodeString(text.substr(begin + 1, end - begin - 2)) : std::string();
    };

    Scanner root(text, 0);
    root.SkipWs();
    std::vector<Member> top;
    if (!root.Object(&top, 0)) return false;
    std::vector<Span> games;
    for (const Member& m : top) {
        if (json_detail::DecodeString(m.key) != "games") continue;
        Scanner list(text, m.valueBegin);
        if (!list.Array(&games, 1)) return false;
    }

    const std::string wantedExe = fold(exeName);
    std::vector<GameIds> byExe, byProduct;
    for (const Span& g : games) {
        std::vector<Member> fields;
        Scanner game(text, g.begin);
        if (!game.Object(&fields, 2)) continue;
        GameIds ids;
        std::string exe;
        bool hasProduct = false;
        for (const Member& f : fields) {
            const std::string name = json_detail::DecodeString(f.key);
            if (name == "exe") {
                exe = fold(str(f.valueBegin, f.valueEnd));
                exe.erase(0, exe.find_last_of("\\/") + 1); // npos + 1 is 0
            } else if (name == "steam_appid") {
                ids.steamAppId = str(f.valueBegin, f.valueEnd);
            } else if (name == "key_prefix") {
                ids.keyPrefix = str(f.valueBegin, f.valueEnd);
            } else if (name == "uplay_ids") {
                std::vector<Span> list;
                Scanner items(text, f.valueBegin);
                if (!items.Array(&list, 3)) continue;
                for (const Span& i : list) {
                    const std::string id = str(i.begin, i.end);
                    if (ids.productId.empty()) ids.productId = id;
                    if (!id.empty() && id == productId) hasProduct = true;
                }
            }
        }
        if (!wantedExe.empty() && exe == wantedExe) byExe.push_back(ids);
        if (hasProduct) byProduct.push_back(ids);
    }

    if (byExe.size() == 1) out = byExe.front();
    else if (byProduct.size() == 1) out = byProduct.front();
    else return false;
    return true;
}

} // namespace ach_core
