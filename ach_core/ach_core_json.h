#pragma once

// Adds one unlock to an achievements.json text while leaving every other byte as it was.
// The file is shared with the Python Hub and other tools, so names, descriptions, progress and
// unknown fields must survive. No Windows or engine dependencies, so it can be tested directly.

#include <cstdlib>
#include <string>
#include <vector>

namespace ach_core {

enum class JsonMergeResult {
    Merged,
    AlreadyEarned,
    Corrupt
};

namespace json_detail {

struct Member {
    std::string key;        // Raw text between the quotes (escapes are not decoded)
    size_t      valueBegin; // [valueBegin, valueEnd) in the scanned text
    size_t      valueEnd;
};

class Scanner {
public:
    Scanner(const std::string& text, size_t pos) : s_(text), p_(pos) {}

    size_t pos() const { return p_; }

    void SkipWs() {
        while (p_ < s_.size() && (s_[p_] == ' ' || s_[p_] == '\t' || s_[p_] == '\r' || s_[p_] == '\n')) ++p_;
    }

    bool Object(std::vector<Member>* members, int depth) {
        if (depth > kMaxDepth || !Take('{')) return false;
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

private:
    static constexpr int kMaxDepth = 32;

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
                ++p_;
            }
        }
        return false;
    }

    bool Array(int depth) {
        if (depth > kMaxDepth || !Take('[')) return false;
        SkipWs();
        if (Take(']')) return true;
        for (;;) {
            SkipWs();
            if (!Value(depth + 1)) return false;
            SkipWs();
            if (Take(']')) return true;
            if (!Take(',')) return false;
        }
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
            case '[': return Array(depth);
            case '"': return String();
            case 't': return Literal("true");
            case 'f': return Literal("false");
            case 'n': return Literal("null");
            default:  return Number();
        }
    }

    const std::string& s_;
    size_t             p_;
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
    if (!root.Object(&members, 0)) return JsonMergeResult::Corrupt;
    const size_t rootEnd = root.pos();
    root.SkipWs();
    if (root.pos() != text.size()) return JsonMergeResult::Corrupt;

    // Like other JSON readers, the last of several equal keys counts.
    const Member* target = nullptr;
    for (const Member& m : members) {
        if (m.key == escapedKey) target = &m;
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
            if (f.key == "earned") {
                earned = json_detail::IsTruthy(raw);
            } else if (f.key != "earned_time") {
                entry += ",\n    \"" + f.key + "\": " + raw;
            }
        }
        if (earned) return JsonMergeResult::AlreadyEarned;
    }
    out = text.substr(0, target->valueBegin) + entry + entryEnd + text.substr(target->valueEnd);
    return JsonMergeResult::Merged;
}

} // namespace ach_core
