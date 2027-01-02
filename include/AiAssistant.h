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
// Optional questions to an AI assistant. The free default is a local model served by Ollama on
// this machine: nothing leaves the computer and no key is needed. A paid provider (Anthropic or
// any OpenAI-compatible endpoint) is optional, chosen with EYE_HORUS_AI_PROVIDER. Off unless the
// local model (or a paid key) is available and the user asks; nothing is sent on its own and no
// answer is ever executed. The question goes only to the provider in use, never anywhere else.
class AiAssistant {
public:
    static bool supported(); // built with libcurl
    static bool configured();
    // "ollama" (free, local, the default), "anthropic" or "openai" (OpenAI-compatible), from
    // EYE_HORUS_AI_PROVIDER. When unset, a paid key in the environment selects that provider,
    // otherwise the free local Ollama path.
    static std::string provider();
    static std::string model(); // EYE_HORUS_AI_MODEL, or empty to auto-pick a local model
    // The environment variable that holds the key for the chosen provider, empty for Ollama.
    static std::string keyName();
    // The local Ollama models installed on this machine (empty if Ollama is not running).
    static std::vector<std::string> localModels();
    // True when the free local Ollama path is the provider in use.
    static bool usesLocal();
    // The model a question will actually use (the env model, or an auto-picked local one).
    static std::string activeModel();
    // Anthropic Messages request body for one question (kept for the simple path and tests).
    static std::string requestBody(const std::string& question, const std::string& context,
                                   const std::string& model);
    // Text of an answer from Anthropic or an OpenAI-compatible service. Throws
    // std::runtime_error with a readable reason.
    static std::string answerText(const std::string& json);
    static std::string ask(const std::string& question, const std::string& context);
    static std::string ask(const std::string& question, const std::string& context,
                           const std::vector<ChatTurn>& history);
    // Frame a target described in words as a request for a step-by-step pentest plan. The plan
    // names a tool and a command for each step; the operator runs each command, Eye Horus never
    // does, and the steps are not chained into automatic recon-scan-exploit.
    static std::string planQuestion(const std::string& scope);
};
} // namespace netops
