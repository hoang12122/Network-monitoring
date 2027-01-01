#include "AiAssistant.h"

#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <map>
#include <memory>
#include <stdexcept>
#include <utility>
#include <vector>
#ifdef NETMON_HAVE_CURL
#include "CaBundle.h"
#include <curl/curl.h>
#endif

namespace netops {
namespace {
std::string quoted(const std::string& text) {
    constexpr char digits[] = "0123456789abcdef";
    std::string out = "\"";
    for (const char c : text) {
        const auto byte = static_cast<unsigned char>(c);
        if (c == '"' || c == '\\') {
            out += '\\';
            out += c;
        } else if (c == '\n') {
            out += "\\n";
        } else if (byte < 0x20U || byte == 0x7fU) {
            out += "\\u00";
            out += digits[byte >> 4U];
            out += digits[byte & 15U];
        } else {
            out += c;
        }
    }
    return out + '"';
}
class Json {
public:
    enum class Kind { Other, String, Array, Object };
    Kind kind = Kind::Other;
    std::string text;
    std::vector<Json> items;
    std::map<std::string, Json> fields;

    const Json* field(const std::string& name) const {
        const auto found = fields.find(name);
        return found == fields.end() ? nullptr : &found->second;
    }
    std::string string(const std::string& name) const {
        const auto* value = field(name);
        return value && value->kind == Kind::String ? value->text : std::string();
    }
};
// Strict enough for answers of one server; every malformed input throws.
class JsonReader {
private:
    const std::string& in_;
    std::size_t at_ = 0;

    [[noreturn]] static void fail() {
        throw std::runtime_error("The AI service sent an unreadable answer");
    }
    void space() {
        while (at_ < in_.size() &&
               (in_[at_] == ' ' || in_[at_] == '\n' || in_[at_] == '\r' || in_[at_] == '\t'))
            ++at_;
    }
    char next() {
        if (at_ >= in_.size())
            fail();
        return in_[at_++];
    }
    bool take(char c) {
        space();
        if (at_ < in_.size() && in_[at_] == c) {
            ++at_;
            return true;
        }
        return false;
    }
    unsigned hex() {
        unsigned value = 0;
        for (int i = 0; i < 4; ++i) {
            const char c = next();
            if (std::isxdigit(static_cast<unsigned char>(c)) == 0)
                fail();
            value = value * 16U + static_cast<unsigned>(c <= '9' ? c - '0' : (c | 32) - 'a' + 10);
        }
        return value;
    }
    static void utf8(std::string& out, unsigned code) {
        const auto put = [&](unsigned value) { out += static_cast<char>(value); };
        if (code < 0x80U) {
            put(code);
        } else if (code < 0x800U) {
            put(0xc0U | (code >> 6U));
            put(0x80U | (code & 63U));
        } else if (code < 0x10000U) {
            put(0xe0U | (code >> 12U));
            put(0x80U | ((code >> 6U) & 63U));
            put(0x80U | (code & 63U));
        } else {
            put(0xf0U | (code >> 18U));
            put(0x80U | ((code >> 12U) & 63U));
            put(0x80U | ((code >> 6U) & 63U));
            put(0x80U | (code & 63U));
        }
    }
    std::string string() {
        std::string out;
        for (;;) {
            const char c = next();
            if (c == '"')
                return out;
            if (c != '\\') {
                out += c;
                continue;
            }
            const char e = next();
            if (e == 'u') {
                unsigned code = hex();
                if (code >= 0xd800U && code < 0xdc00U) {
                    if (next() != '\\' || next() != 'u')
                        fail();
                    const unsigned low = hex();
                    if (low < 0xdc00U || low > 0xdfffU)
                        fail();
                    code = 0x10000U + ((code - 0xd800U) << 10U) + (low - 0xdc00U);
                } else if (code >= 0xdc00U && code < 0xe000U) {
                    fail();
                }
                utf8(out, code);
            } else if (e == 'n') {
                out += '\n';
            } else if (e == 't') {
                out += '\t';
            } else if (e == 'r' || e == 'b' || e == 'f') {
                out += ' ';
            } else if (e == '"' || e == '\\' || e == '/') {
                out += e;
            } else {
                fail();
            }
        }
    }
    Json value(int depth) {
        if (depth > 32)
            fail();
        Json out;
        if (take('"')) {
            out.kind = Json::Kind::String;
            out.text = string();
        } else if (take('[')) {
            out.kind = Json::Kind::Array;
            if (take(']'))
                return out;
            do
                out.items.push_back(value(depth + 1));
            while (take(','));
            if (!take(']'))
                fail();
        } else if (take('{')) {
            out.kind = Json::Kind::Object;
            if (take('}'))
                return out;
            do {
                if (!take('"'))
                    fail();
                auto name = string();
                if (!take(':'))
                    fail();
                out.fields[std::move(name)] = value(depth + 1);
            } while (take(','));
            if (!take('}'))
                fail();
        } else { // number, true, false, null
            const auto start = at_;
            while (at_ < in_.size() && (std::isalnum(static_cast<unsigned char>(in_[at_])) != 0 ||
                                        in_[at_] == '-' || in_[at_] == '+' || in_[at_] == '.'))
                ++at_;
            if (at_ == start)
                fail();
            out.text = in_.substr(start, at_ - start);
        }
        return out;
    }

public:
    explicit JsonReader(const std::string& in) : in_(in) {}
    Json read() {
        auto out = value(0);
        space();
        if (at_ != in_.size())
            fail();
        return out;
    }
};
// Answers reach the terminal: drop control characters that could drive it.
std::string printable(const std::string& text) {
    std::string out;
    for (std::size_t i = 0; i < text.size(); ++i) {
        const auto c = static_cast<unsigned char>(text[i]);
        const bool c1 =
            c == 0xc2U && i + 1 < text.size() && static_cast<unsigned char>(text[i + 1]) < 0xa0U;
        if (c1)
            ++i;
        else if (c == '\n' || c == '\t' || (c >= 0x20U && c != 0x7fU))
            out += text[i];
    }
    return out;
}
const char* const kInstructions =
    "You are the tool assistant of Eye Horus, a network monitoring program used for study, for "
    "labs and for networks its user is allowed to test. Help choose and use security tools, "
    "lean towards defence, and for every weakness say how to detect it and how to fix it. "
    "Assume the user may only test systems they own or have written permission for, and say so "
    "when a step sends traffic to another system. Explain testing tools with practice machines "
    "such as Metasploitable or DVWA on an isolated network. Do not give steps against systems of "
    "others, ways to avoid detection, or malware. Answer briefly, in the language of the "
    "question, as plain text for a terminal.";
} // namespace

bool AiAssistant::supported() {
#ifdef NETMON_HAVE_CURL
    return true;
#else
    return false;
#endif
}
bool AiAssistant::configured() {
    const char* key = std::getenv("ANTHROPIC_API_KEY");
    const char* model = std::getenv("EYE_HORUS_AI_MODEL");
    return key && *key && model && *model;
}
std::string AiAssistant::requestBody(const std::string& question, const std::string& context,
                                     const std::string& model) {
    return "{\"model\":" + quoted(model) +
           ",\"max_tokens\":16000,\"system\":" + quoted(kInstructions) +
           ",\"messages\":[{\"role\":\"user\",\"content\":" +
           quoted("What Eye Horus knows:\n" + context + "\nQuestion: " + question) + "}]}";
}
std::string AiAssistant::answerText(const std::string& json) {
    const auto root = JsonReader(json).read();
    if (root.string("type") == "error") {
        const auto* error = root.field("error");
        throw std::runtime_error("The AI service refused the request: " +
                                 printable(error ? error->string("message") : std::string()));
    }
    if (root.string("stop_reason") == "refusal")
        throw std::runtime_error("The AI service declined this question");
    std::string text;
    if (const auto* content = root.field("content"))
        for (const auto& block : content->items)
            if (block.string("type") == "text")
                text += block.string("text");
    if (text.empty())
        throw std::runtime_error("The AI service sent no text");
    if (root.string("stop_reason") == "max_tokens")
        text += "\n[...]";
    return printable(text);
}
std::string AiAssistant::ask(const std::string& question, const std::string& context) {
    if (!supported())
        throw std::runtime_error("This build has no HTTPS client; the offline advice still works");
    if (!configured())
        throw std::runtime_error("AI is off. To turn it on, set ANTHROPIC_API_KEY and "
                                 "EYE_HORUS_AI_MODEL (model names: "
                                 "https://platform.claude.com/docs/en/about-claude/models)");
    if (question.empty() || question.size() > 4000)
        throw std::invalid_argument("The question must have 1 to 4000 characters");
#ifdef NETMON_HAVE_CURL
    static constexpr std::size_t kLargestAnswer = 1024U * 1024U;
    const std::string key = std::getenv("ANTHROPIC_API_KEY");
    if (key.size() > 512 || key.find_first_of("\r\n \t") != std::string::npos)
        throw std::invalid_argument("ANTHROPIC_API_KEY is not valid");
    static const bool initialized = curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK;
    const std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> handle(
        initialized ? curl_easy_init() : nullptr, &curl_easy_cleanup);
    std::unique_ptr<curl_slist, decltype(&curl_slist_free_all)> headers(nullptr,
                                                                        &curl_slist_free_all);
    for (const auto& line : {std::string("Content-Type: application/json"),
                             std::string("anthropic-version: 2026-10-21"), "x-api-key: " + key}) {
        curl_slist* longer = curl_slist_append(headers.get(), line.c_str());
        if (!longer)
            throw std::runtime_error("Out of memory");
        (void)headers.release();
        headers.reset(longer);
    }
    const auto body =
        requestBody(question, context, std::string(std::getenv("EYE_HORUS_AI_MODEL")));
    std::string answer;
    const auto store = [](char* data, std::size_t size, std::size_t count,
                          void* out) -> std::size_t {
        auto& text = *static_cast<std::string*>(out);
        if (text.size() + size * count > kLargestAnswer)
            return 0;
        text.append(data, size * count);
        return size * count;
    };
    auto* h = handle.get();
    if (!h ||
        curl_easy_setopt(h, CURLOPT_URL, "https://api.anthropic.com/v1/messages") != CURLE_OK ||
        curl_easy_setopt(h, CURLOPT_HTTPHEADER, headers.get()) != CURLE_OK ||
        curl_easy_setopt(h, CURLOPT_POSTFIELDS, body.c_str()) != CURLE_OK ||
        curl_easy_setopt(h, CURLOPT_POSTFIELDSIZE, static_cast<long>(body.size())) != CURLE_OK ||
        curl_easy_setopt(h, CURLOPT_FOLLOWLOCATION, 0L) != CURLE_OK ||
        curl_easy_setopt(h, CURLOPT_SSL_VERIFYPEER, 1L) != CURLE_OK ||
        curl_easy_setopt(h, CURLOPT_SSL_VERIFYHOST, 2L) != CURLE_OK ||
        curl_easy_setopt(h, CURLOPT_CONNECTTIMEOUT_MS, 10000L) != CURLE_OK ||
        curl_easy_setopt(h, CURLOPT_TIMEOUT_MS, 300000L) != CURLE_OK ||
        curl_easy_setopt(h, CURLOPT_NOSIGNAL, 1L) != CURLE_OK ||
        curl_easy_setopt(h, CURLOPT_WRITEFUNCTION, +store) != CURLE_OK ||
        curl_easy_setopt(h, CURLOPT_WRITEDATA, &answer) != CURLE_OK || !useSystemCertificates(h))
        throw std::runtime_error("The HTTPS client could not start");
    const auto result = curl_easy_perform(h);
    if (result != CURLE_OK)
        throw std::runtime_error(std::string("The AI service cannot be reached: ") +
                                 curl_easy_strerror(result));
    return answerText(answer);
#else
    (void)context;
    return {};
#endif
}
} // namespace netops
