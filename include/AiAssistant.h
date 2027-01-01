#pragma once
#include <string>

namespace netops {
// Optional questions to Claude over HTTPS. Off unless ANTHROPIC_API_KEY is set and the
// user asks a question; nothing is sent on its own and no answer is ever executed.
class AiAssistant {
public:
    static bool supported(); // built with libcurl
    static bool configured();
    static std::string requestBody(const std::string& question, const std::string& context,
                                   const std::string& model);
    // Text of a Messages API answer. Throws std::runtime_error with a readable reason.
    static std::string answerText(const std::string& json);
    static std::string ask(const std::string& question, const std::string& context);
};
} // namespace netops
