#pragma once
#include <map>
#include <string>
#include <vector>

namespace netops {
// One value of a JSON document received from a server.
class JsonValue {
public:
    enum class Kind { Other, String, Array, Object };
    Kind kind = Kind::Other;
    std::string text;
    std::vector<JsonValue> items;
    std::map<std::string, JsonValue> fields;

    const JsonValue* field(const std::string& name) const {
        const auto found = fields.find(name);
        return found == fields.end() ? nullptr : &found->second;
    }
    // Text of a string field; empty when it is missing or of another kind.
    std::string string(const std::string& name) const {
        const auto* value = field(name);
        return value && value->kind == Kind::String ? value->text : std::string();
    }

    // Strict: every malformed document throws std::runtime_error, naming the sender.
    static JsonValue parse(const std::string& text, const std::string& sender);
};
// Text from a server may reach the terminal: drops control characters that could drive it.
std::string printableText(const std::string& text);
} // namespace netops
