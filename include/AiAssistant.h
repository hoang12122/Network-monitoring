#pragma once
#include <string>
#include <vector>

namespace netops {
// One earlier turn of the conversation, so the assistant can follow up.
class ChatTurn {
public:
    std::string role; // "user" or "assistant"
    std::string text;
};
// Optional questions to an AI assistant over HTTPS. Off unless a key and a model are set and
// the user asks a question; nothing is sent on its own and no answer is ever executed. The key
// and the question go only to the provider the user chose (Anthropic, or any OpenAI-compatible
// endpoint such as OpenAI or a local server), never anywhere else.
class AiAssistant {
public:
    static bool supported(); // built with libcurl
    static bool configured();
    // "anthropic" or "openai" (OpenAI-compatible), from EYE_HORUS_AI_PROVIDER.
    static std::string provider();
    static std::string model(); // EYE_HORUS_AI_MODEL
    // The environment variable that holds the key for the chosen provider.
    static std::string keyName();
    // Anthropic Messages request body for one question (kept for the simple path and tests).
    static std::string requestBody(const std::string& question, const std::string& context,
                                   const std::string& model);
    // Text of an answer from Anthropic or an OpenAI-compatible service. Throws
    // std::runtime_error with a readable reason.
    static std::string answerText(const std::string& json);
    static std::string ask(const std::string& question, const std::string& context);
    static std::string ask(const std::string& question, const std::string& context,
                           const std::vector<ChatTurn>& history);
};
} // namespace netops
