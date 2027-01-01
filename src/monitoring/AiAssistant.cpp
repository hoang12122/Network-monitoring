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
    return HttpCall::supported();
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
    const auto root = JsonValue::parse(json, "The AI service");
    if (root.string("type") == "error") {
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
    if (!supported())
        throw std::runtime_error("This build has no HTTPS client; the offline advice still works");
    if (!configured())
        throw std::runtime_error("AI is off. To turn it on, set ANTHROPIC_API_KEY and "
                                 "EYE_HORUS_AI_MODEL (model names: "
                                 "https://platform.claude.com/docs/en/about-claude/models)");
    if (question.empty() || question.size() > 4000)
        throw std::invalid_argument("The question must have 1 to 4000 characters");
    const std::string key = std::getenv("ANTHROPIC_API_KEY");
    if (key.size() > 512 || key.find_first_of("\r\n \t") != std::string::npos)
        throw std::invalid_argument("ANTHROPIC_API_KEY is not valid");
    HttpCall call;
    call.url = "https://api.anthropic.com/v1/messages";
    call.headers = {"Content-Type: application/json", "anthropic-version: 2026-10-21",
                    "x-api-key: " + key};
    call.body = requestBody(question, context, std::getenv("EYE_HORUS_AI_MODEL"));
    call.seconds = 300;
    return answerText(call.send("The AI service").body);
}
} // namespace netops
