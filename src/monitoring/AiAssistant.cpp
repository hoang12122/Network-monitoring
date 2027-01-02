#include "AiAssistant.h"

#include "HttpCall.h"
#include "JsonReader.h"

#include <cstdlib>
#include <stdexcept>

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
const char* const kInstructions =
    "You are the security assistant of Eye Horus, a network monitoring program used for study, "
    "for labs and for networks its user is allowed to test. Use what Eye Horus has found (open "
    "ports, vulnerabilities, CVEs, alerts) to answer. For each weakness, name the tool and the "
    "method to test it AND how to detect and fix it; lean towards defence. Assume the user may "
    "only test systems they own or have written permission for, and say so when a step sends "
    "traffic to another system. Show commands with placeholders such as <host>; never run "
    "anything yourself, and never claim to have run a tool. Explain testing tools with practice "
    "machines such as Metasploitable or DVWA on an isolated network. Do not give steps against "
    "systems of other people, ways to avoid detection, or malware. Answer briefly, in the "
    "language of the question, as plain text for a terminal.";

std::string envOr(const char* name, const std::string& fallback = {}) {
    const char* value = std::getenv(name);
    return value && *value ? std::string(value) : fallback;
}
bool isOpenAi() {
    std::string kind = envOr("EYE_HORUS_AI_PROVIDER", "anthropic");
    for (char& c : kind)
        c = static_cast<char>((c >= 'A' && c <= 'Z') ? c - 'A' + 'a' : c);
    return kind == "openai" || kind == "openai-compatible" || kind == "ollama" ||
           kind == "compatible";
}
std::string apiKey() {
    return envOr("EYE_HORUS_AI_KEY", envOr(isOpenAi() ? "OPENAI_API_KEY" : "ANTHROPIC_API_KEY"));
}
std::string endpoint() {
    return envOr("EYE_HORUS_AI_URL", isOpenAi() ? "https://api.openai.com/v1/chat/completions"
                                                : "https://api.anthropic.com/v1/messages");
}
// A chat message object {"role":...,"content":...}.
std::string message(const std::string& role, const std::string& content) {
    return "{\"role\":" + quoted(role) + ",\"content\":" + quoted(content) + "}";
}
std::string historyMessages(const std::vector<ChatTurn>& history) {
    std::string out;
    std::size_t start = history.size() > 12 ? history.size() - 12 : 0;
    for (std::size_t i = start; i < history.size(); ++i) {
        const auto& turn = history[i];
        if (turn.text.empty() || turn.text.size() > 8000)
            continue;
        const std::string role = turn.role == "assistant" ? "assistant" : "user";
        out += message(role, turn.text) + ",";
    }
    return out;
}
std::string anthropicBody(const std::string& model, const std::string& userContent,
                          const std::vector<ChatTurn>& history) {
    return "{\"model\":" + quoted(model) +
           ",\"max_tokens\":16000,\"system\":" + quoted(kInstructions) + ",\"messages\":[" +
           historyMessages(history) + message("user", userContent) + "]}";
}
std::string openAiBody(const std::string& model, const std::string& userContent,
                       const std::vector<ChatTurn>& history) {
    return "{\"model\":" + quoted(model) + ",\"max_tokens\":16000,\"messages\":[" +
           message("system", kInstructions) + "," + historyMessages(history) +
           message("user", userContent) + "]}";
}
} // namespace

bool AiAssistant::supported() {
    return HttpCall::supported();
}
std::string AiAssistant::provider() {
    return isOpenAi() ? "openai" : "anthropic";
}
std::string AiAssistant::model() {
    return envOr("EYE_HORUS_AI_MODEL");
}
std::string AiAssistant::keyName() {
    if (!envOr("EYE_HORUS_AI_KEY").empty())
        return "EYE_HORUS_AI_KEY";
    return isOpenAi() ? "OPENAI_API_KEY" : "ANTHROPIC_API_KEY";
}
bool AiAssistant::configured() {
    return !apiKey().empty() && !model().empty();
}
std::string AiAssistant::requestBody(const std::string& question, const std::string& context,
                                     const std::string& model) {
    return anthropicBody(model, "What Eye Horus knows:\n" + context + "\nQuestion: " + question,
                         {});
}
std::string AiAssistant::answerText(const std::string& json) {
    const auto root = JsonValue::parse(json, "The AI service");
    // An OpenAI-compatible answer carries "choices"; Anthropic carries "content".
    if (const auto* choices = root.field("choices")) {
        if (!choices->items.empty()) {
            const auto* msg = choices->items.front().field("message");
            const std::string text = msg ? msg->string("content") : std::string();
            if (!text.empty())
                return printableText(text);
        }
    }
    if (root.string("type") == "error" || (root.field("error") && !root.field("content"))) {
        const auto* error = root.field("error");
        throw std::runtime_error("The AI service refused the request: " +
                                 printableText(error ? error->string("message") : std::string()));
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
    return printableText(text);
}
std::string AiAssistant::ask(const std::string& question, const std::string& context) {
    return ask(question, context, {});
}
std::string AiAssistant::ask(const std::string& question, const std::string& context,
                             const std::vector<ChatTurn>& history) {
    if (!supported())
        throw std::runtime_error("This build has no HTTPS client; the offline advice still works");
    if (!configured())
        throw std::runtime_error(
            "AI is off. Set a model in EYE_HORUS_AI_MODEL and a key in " + keyName() +
            " (provider in EYE_HORUS_AI_PROVIDER: anthropic or openai; optional endpoint in "
            "EYE_HORUS_AI_URL).");
    if (question.empty() || question.size() > 4000)
        throw std::invalid_argument("The question must have 1 to 4000 characters");
    const std::string key = apiKey();
    if (key.size() > 512 || key.find_first_of("\r\n \t") != std::string::npos)
        throw std::invalid_argument(keyName() + " is not valid");
    const std::string url = endpoint();
    if ((url.rfind("https://", 0) != 0 && url.rfind("http://", 0) != 0) ||
        url.find_first_of("\r\n \t") != std::string::npos)
        throw std::invalid_argument("EYE_HORUS_AI_URL must be a plain http(s) address");
    const std::string content = "What Eye Horus knows:\n" + context + "\nQuestion: " + question;
    HttpCall call;
    call.url = url;
    if (isOpenAi()) {
        call.headers = {"Content-Type: application/json", "Authorization: Bearer " + key};
        call.body = openAiBody(model(), content, history);
    } else {
        call.headers = {"Content-Type: application/json", "anthropic-version: 2026-10-21",
                        "x-api-key: " + key};
        call.body = anthropicBody(model(), content, history);
    }
    call.seconds = 300;
    return answerText(call.send("The AI service").body);
}
} // namespace netops
