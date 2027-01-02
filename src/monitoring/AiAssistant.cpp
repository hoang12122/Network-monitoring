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
    "systems of other people, ways to avoid detection, or malware. When asked for a plan, give "
    "numbered steps from reconnaissance to careful manual verification; for each step give the "
    "goal, the tool, one command to run, and what result to look for. The operator runs each "
    "command by hand and decides whether to go on; you never run anything and never present the "
    "steps as an automatic chain. Answer briefly, in the language of the question, as plain text "
    "for a terminal.";

std::string envOr(const char* name, const std::string& fallback = {}) {
    const char* value = std::getenv(name);
    return value && *value ? std::string(value) : fallback;
}
std::string lower(std::string text) {
    for (char& c : text)
        c = static_cast<char>((c >= 'A' && c <= 'Z') ? c - 'A' + 'a' : c);
    return text;
}
// The provider in use: "ollama" (free, local), "openai" or "anthropic". When
// EYE_HORUS_AI_PROVIDER is unset, a paid key in the environment selects that provider; with no
// key the free local Ollama path is the default.
std::string providerName() {
    const std::string kind = lower(envOr("EYE_HORUS_AI_PROVIDER"));
    if (kind == "openai" || kind == "openai-compatible" || kind == "compatible")
        return "openai";
    if (kind == "anthropic" || kind == "claude")
        return "anthropic";
    if (kind == "ollama" || kind == "local" || kind == "free")
        return "ollama";
    if (!kind.empty())
        return "ollama"; // an unknown name is treated as an OpenAI-compatible local server
    if (!envOr("OPENAI_API_KEY").empty())
        return "openai";
    if (!envOr("ANTHROPIC_API_KEY").empty() || !envOr("EYE_HORUS_AI_KEY").empty())
        return "anthropic";
    return "ollama";
}
// Both OpenAI and Ollama speak the OpenAI chat-completions wire format.
bool usesOpenAiWire() {
    const std::string prov = providerName();
    return prov == "openai" || prov == "ollama";
}
std::string ollamaBase() {
    std::string base = envOr("EYE_HORUS_OLLAMA_HOST", "http://localhost:11434");
    while (!base.empty() && base.back() == '/')
        base.pop_back();
    return base;
}
std::string apiKey() {
    if (providerName() == "ollama")
        return {}; // a local model needs no key
    return envOr("EYE_HORUS_AI_KEY",
                 envOr(providerName() == "openai" ? "OPENAI_API_KEY" : "ANTHROPIC_API_KEY"));
}
std::string endpoint() {
    const std::string prov = providerName();
    if (prov == "ollama")
        return envOr("EYE_HORUS_AI_URL", ollamaBase() + "/v1/chat/completions");
    return envOr("EYE_HORUS_AI_URL", prov == "openai" ? "https://api.openai.com/v1/chat/completions"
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
    return providerName();
}
std::string AiAssistant::model() {
    return envOr("EYE_HORUS_AI_MODEL");
}
std::string AiAssistant::keyName() {
    if (providerName() == "ollama")
        return {}; // free local model, no key
    if (!envOr("EYE_HORUS_AI_KEY").empty())
        return "EYE_HORUS_AI_KEY";
    return providerName() == "openai" ? "OPENAI_API_KEY" : "ANTHROPIC_API_KEY";
}
bool AiAssistant::usesLocal() {
    return providerName() == "ollama";
}
std::vector<std::string> AiAssistant::localModels() {
    std::vector<std::string> out;
    if (!supported())
        return out;
    HttpCall call;
    call.url = ollamaBase() + "/api/tags";
    call.proxy = false; // a server on this machine, not through the web proxy
    call.seconds = 3;
    HttpAnswer answer;
    try {
        answer = call.send("Ollama");
    } catch (const std::exception&) {
        return out; // Ollama is not running
    }
    if (answer.status != 200)
        return out;
    try {
        const auto root = JsonValue::parse(answer.body, "Ollama");
        if (const auto* models = root.field("models"))
            for (const auto& entry : models->items) {
                const std::string name = entry.string("name");
                if (!name.empty())
                    out.push_back(name);
            }
    } catch (const std::exception&) {
        // A reply we cannot read means no usable model.
    }
    return out;
}
std::string AiAssistant::activeModel() {
    const std::string configured = model();
    if (!configured.empty())
        return configured;
    if (usesLocal()) {
        const auto models = localModels();
        if (!models.empty())
            return models.front();
    }
    return {};
}
bool AiAssistant::configured() {
    if (!supported())
        return false;
    if (usesLocal())
        return !activeModel().empty(); // a local model is installed and Ollama is running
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
std::string AiAssistant::planQuestion(const std::string& scope) {
    const std::string trimmedScope = scope.empty() ? "the authorized target in scope" : scope;
    return "Make a step-by-step penetration-testing plan for a target I am authorized to test: " +
           trimmedScope +
           ". Number each step from reconnaissance to careful manual verification. For every "
           "step give the goal, the tool, one exact command, and what result to look for. I run "
           "each command by hand and decide whether to continue; do not present the steps as an "
           "automatic chain and do not attempt any exploitation on my behalf. Use only the "
           "results Eye Horus already has, and keep commands to internal or authorized addresses.";
}
std::string AiAssistant::ask(const std::string& question, const std::string& context) {
    return ask(question, context, {});
}
std::string AiAssistant::ask(const std::string& question, const std::string& context,
                             const std::vector<ChatTurn>& history) {
    if (!supported())
        throw std::runtime_error("This build has no HTTPS client; the offline advice still works");
    if (!configured()) {
        if (usesLocal())
            throw std::runtime_error(
                "Free local AI is off. Install Ollama (https://ollama.com) and pull a model, for "
                "example: ollama pull llama3.1 . Eye Horus then finds it automatically, with no "
                "key and nothing leaving this machine. The offline advice still works meanwhile.");
        throw std::runtime_error(
            "AI is off. Set a model in EYE_HORUS_AI_MODEL and a key in " + keyName() +
            " (provider in EYE_HORUS_AI_PROVIDER: anthropic or openai; leave it unset to use a "
            "free local Ollama model instead).");
    }
    if (question.empty() || question.size() > 4000)
        throw std::invalid_argument("The question must have 1 to 4000 characters");
    const bool local = usesLocal();
    const std::string key = apiKey();
    if (!local && (key.size() > 512 || key.find_first_of("\r\n \t") != std::string::npos))
        throw std::invalid_argument(keyName() + " is not valid");
    const std::string url = endpoint();
    if ((url.rfind("https://", 0) != 0 && url.rfind("http://", 0) != 0) ||
        url.find_first_of("\r\n \t") != std::string::npos)
        throw std::invalid_argument("EYE_HORUS_AI_URL must be a plain http(s) address");
    const std::string content = "What Eye Horus knows:\n" + context + "\nQuestion: " + question;
    HttpCall call;
    call.url = url;
    call.proxy = !local; // a local model is reached directly, not through the web proxy
    if (usesOpenAiWire()) {
        call.headers = {"Content-Type: application/json"};
        if (!local)
            call.headers.push_back("Authorization: Bearer " + key);
        call.body = openAiBody(activeModel(), content, history);
    } else {
        call.headers = {"Content-Type: application/json", "anthropic-version: 2026-10-21",
                        "x-api-key: " + key};
        call.body = anthropicBody(activeModel(), content, history);
    }
    call.seconds = 300;
    return answerText(call.send(local ? "Ollama" : "The AI service").body);
}
} // namespace netops
