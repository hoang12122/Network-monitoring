# Turns files into one C++ source. cmake -DFILES=<list> -DOUTPUT=<file> -P EmbedWeb.cmake
set(arrays "")
set(table "")
set(index 0)
foreach(file IN LISTS FILES)
    get_filename_component(name "${file}" NAME)
    get_filename_component(extension "${file}" EXT)
    if(extension STREQUAL ".html")
        set(type "text/html; charset=utf-8")
    elseif(extension STREQUAL ".css")
        set(type "text/css; charset=utf-8")
    elseif(extension STREQUAL ".js")
        set(type "text/javascript; charset=utf-8")
    elseif(extension STREQUAL ".svg")
        set(type "image/svg+xml")
    else()
        message(FATAL_ERROR "No media type for ${file}")
    endif()
    file(READ "${file}" bytes HEX)
    string(REGEX REPLACE "(................................................................)" "\\1\n" bytes "${bytes}")
    string(REGEX REPLACE "([0-9a-f][0-9a-f])" "0x\\1," bytes "${bytes}")
    string(APPEND arrays "const unsigned char asset${index}[] = {\n${bytes}};\n")
    string(APPEND table "    {\"/${name}\", \"${type}\", asset${index}, sizeof(asset${index})},\n")
    math(EXPR index "${index} + 1")
endforeach()
file(WRITE "${OUTPUT}" "// Generated from web/ by cmake/EmbedWeb.cmake.
#include \"eye_horus/WebConsole.h\"

namespace eyehorus {
namespace {
${arrays}const WebAsset assets[] = {
${table}};
} // namespace
const WebAsset* findWebAsset(const std::string& path) {
    for (const auto& asset : assets)
        if (path == asset.path)
            return &asset;
    return nullptr;
}
} // namespace eyehorus
")
