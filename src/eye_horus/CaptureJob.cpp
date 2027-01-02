#include "eye_horus/CaptureJob.h"
#include "PcapInspector.h"
#include "PcapWriter.h"
#include "eye_horus/Topology.h"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <memory>
#include <ostream>
#include <stdexcept>
#include <utility>
#include <vector>

namespace eyehorus {
namespace {
constexpr std::size_t kTracked = 4096; // addresses remembered during one capture

std::uint64_t unixMs() {
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                          std::chrono::system_clock::now().time_since_epoch())
                                          .count());
}
std::size_t group(netops::PacketKind kind) {
    switch (kind) {
        case netops::PacketKind::Tcp:
            return 0;
        case netops::PacketKind::Udp:
            return 1;
        case netops::PacketKind::Icmp:
            return 2;
        case netops::PacketKind::Arp:
            return 3;
        case netops::PacketKind::Ipv6Other:
            return 4;
        default:
            return 5;
    }
}
} // namespace

CaptureJob::CaptureJob(std::string dataDir) : dataDir_(std::move(dataDir)) {}
CaptureJob::~CaptureJob() {
    cancelled_ = true;
    if (thread_.joinable())
        thread_.join();
}
void CaptureJob::start(const Request& request) {
    if (request.seconds < 1 || request.seconds > 300)
        throw std::invalid_argument("Duration must be 1-300 seconds");
    std::string problem;
    const auto known = netops::PacketTelemetry::describedInterfaces(&problem);
    const auto chosen = std::find_if(known.begin(), known.end(), [&](const auto& item) {
        return item.name == request.interfaceName;
    });
    if (chosen == known.end())
        throw std::invalid_argument(known.empty() ? problem : "Choose an interface from the list");
    if (running_.exchange(true))
        throw std::runtime_error("A capture is already running");
    if (thread_.joinable())
        thread_.join();
    cancelled_ = false;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        result_ = Result();
        result_.request = request;
        result_.startedMs = unixMs();
        result_.started = true;
    }
    try {
        thread_ = std::thread(&CaptureJob::run, this, request, *chosen);
    } catch (...) {
        running_ = false;
        throw;
    }
}
void CaptureJob::count(const unsigned char* bytes, std::size_t captured, std::size_t wire,
                       int linkType, std::uint64_t unixMicros) {
    const auto summary = netops::PacketTelemetry::parse(bytes, captured, wire, linkType);
    const auto layers = netops::PacketLayers::inspect(bytes, captured, wire, linkType);
    const auto kind = group(summary.kind());
    const auto from = layers.sourceAddress(), to = layers.destinationAddress();
    std::string conversation;
    if (!from.empty()) {
        conversation = std::min(from, to) + " - " + std::max(from, to);
        // The lower port is the service in nearly every conversation.
        const auto port = std::min(layers.sourcePort(), layers.destinationPort());
        if (port && (layers.transport() == 6 || layers.transport() == 17))
            conversation += (layers.transport() == 6 ? " TCP " : " UDP ") + std::to_string(port);
    }
    const std::lock_guard<std::mutex> lock(mutex_);
    ++result_.frames;
    result_.bytes += wire;
    result_.resets += summary.rst() ? 1U : 0U;
    result_.syns += summary.syn() ? 1U : 0U;
    result_.malformed += layers.malformed() ? 1U : 0U;
    result_.groups[kind].add(wire);
    result_.apps[static_cast<std::size_t>(layers.app())].add(wire);
    const auto second = unixMicros / 1000000U;
    if (result_.perSecond.size() < 400 || result_.perSecond.count(second))
        result_.perSecond[second][kind] += wire;
    const auto add = [&](Volumes& volumes, const std::string& name) {
        if (!name.empty() && (volumes.size() < kTracked || volumes.count(name)))
            volumes[name].add(wire);
    };
    add(result_.hosts, from);
    if (to != from)
        add(result_.hosts, to);
    add(result_.conversations, conversation);
}
void CaptureJob::run(Request request, netops::CaptureInterface chosen) {
    std::string error, file;
    std::int64_t links = -1;
    netops::CaptureReport report;
    try {
        std::unique_ptr<netops::PcapWriter> writer;
        std::filesystem::path path;
        if (request.save) {
            const auto directory = std::filesystem::path(dataDir_) / "captures";
            std::filesystem::create_directories(directory);
            path = directory / ("capture-" + std::to_string(unixMs() / 1000U) + ".pcap");
            writer = std::make_unique<netops::PcapWriter>(path.string());
        }
        NeighborCollector collector(localHostEnd(
            chosen.description.empty() ? chosen.name : chosen.description, chosen.mac));
        netops::CaptureOptions options;
        options.seconds = request.seconds;
        options.promiscuous = request.promiscuous || request.discovery;
        options.discoveryOnly = request.discovery;
        options.frameLimit = 5000000;
        options.stopped = [this] { return cancelled_.load(); };
        bool stored = true;
        options.sink = [&](const unsigned char* bytes, std::size_t captured, std::size_t wire,
                           int link, std::uint64_t micros) {
            count(bytes, captured, wire, link, micros);
            if (request.discovery)
                collector.add(bytes, captured, wire, link, micros / 1000000U);
            if (writer)
                stored = writer->write(bytes, captured, wire, link, micros) && stored;
        };
        report = netops::PacketTelemetry::capture(chosen.name, options);
        error = report.error();
        if (request.discovery && error.empty()) {
            const auto found = collector.links();
            if (!found.empty())
                TopologyStore(dataDir_).update(found);
            links = static_cast<std::int64_t>(found.size());
        }
        if (writer) {
            const bool complete = writer->finish() && stored;
            const bool empty = writer->frames() == 0;
            writer.reset();
            if (empty) {
                std::error_code ignored;
                std::filesystem::remove(path, ignored);
            } else {
                file = path.filename().string();
                if (!complete && error.empty())
                    error = "The capture file is incomplete (disk error)";
            }
        }
    } catch (const std::exception& e) {
        error = e.what();
    }
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        result_.error = error;
        result_.file = file;
        result_.links = links;
        result_.source = report.source();
        if (report.dropped())
            result_.dropped = static_cast<std::int64_t>(*report.dropped());
    }
    running_ = false;
}
CaptureJob::Result CaptureJob::result() const {
    const std::lock_guard<std::mutex> lock(mutex_);
    return result_;
}
CaptureJob::Result CaptureJob::read(const std::string& path) {
    CaptureJob job{std::string()};
    std::uint64_t first = 0, last = 0;
    // The reader describes each frame as well and stops at a stream that fails, so the
    // stream has to accept everything.
    class Nothing : public std::streambuf {
        int overflow(int c) override {
            return traits_type::not_eof(c);
        }
    } nothing;
    std::ostream ignored(&nothing);
    const bool whole = netops::PcapInspector::readFrames(
        path, ignored,
        [&](const unsigned char* bytes, std::size_t captured, std::size_t wire, int link,
            const std::string&, std::uint64_t micros) {
            if (first == 0)
                first = micros;
            last = std::max(last, micros);
            job.count(bytes, captured, wire, link, micros);
        });
    auto out = job.result();
    out.started = true;
    out.startedMs = first / 1000U;
    out.request.seconds = static_cast<unsigned>((last - first + 999999U) / 1000000U);
    out.file = std::filesystem::path(path).filename().string();
    if (!whole)
        out.error = "The capture file was read only in part";
    return out;
}
std::vector<std::pair<std::string, CaptureJob::Volume>> CaptureJob::top(const Volumes& volumes) {
    std::vector<std::pair<std::string, Volume>> rows(volumes.begin(), volumes.end());
    std::stable_sort(rows.begin(), rows.end(),
                     [](const auto& a, const auto& b) { return a.second.bytes > b.second.bytes; });
    if (rows.size() > kTop)
        rows.resize(kTop);
    return rows;
}
bool CaptureJob::validName(const std::string& name) {
    const std::string front = "capture-", back = ".pcap";
    return name.size() > front.size() + back.size() && name.size() < 64 &&
           name.compare(0, front.size(), front) == 0 &&
           name.compare(name.size() - back.size(), back.size(), back) == 0 &&
           name.substr(front.size(), name.size() - front.size() - back.size())
                   .find_first_not_of("0123456789") == std::string::npos;
}
std::string CaptureJob::newestFile(const std::string& dataDir) {
    std::string newest;
    std::error_code ec;
    for (std::filesystem::directory_iterator it(std::filesystem::path(dataDir) / "captures", ec),
         end;
         !ec && it != end; it.increment(ec)) {
        const auto name = it->path().filename().string();
        if (validName(name) &&
            std::make_pair(name.size(), name) > std::make_pair(newest.size(), newest))
            newest = name;
    }
    return newest;
}
void CaptureJob::writeTop(Json& json, const std::string& name, const Volumes& volumes) {
    json.key(name).open('[');
    for (const auto& row : top(volumes))
        json.open('[').value(row.first).value(row.second.frames).value(row.second.bytes).close(']');
    json.close(']');
}
void CaptureJob::write(Json& json) const {
    const std::lock_guard<std::mutex> lock(mutex_);
    const auto& r = result_;
    json.open('{').field("running", running_.load()).field("started", r.started);
    json.field("interface", r.request.interfaceName).field("seconds", r.request.seconds);
    json.field("discovery", r.request.discovery).field("startedMs", r.startedMs);
    json.field("frames", r.frames).field("bytes", r.bytes).field("resets", r.resets);
    json.field("syns", r.syns).field("malformed", r.malformed).field("dropped", r.dropped);
    json.field("links", r.links).field("error", r.error).field("source", r.source);
    json.field("file", r.file);
    json.key("series").open('[');
    for (const auto& second : r.perSecond) {
        json.open('[').value(second.first * 1000U);
        for (const auto bytes : second.second)
            json.value(bytes);
        json.close(']');
    }
    json.close(']').key("groups").open('[');
    for (const auto& item : r.groups)
        json.open('[').value(item.frames).value(item.bytes).close(']');
    json.close(']').key("apps").open('[');
    for (std::size_t i = 0; i < kApps; ++i)
        if (r.apps[i].frames)
            json.open('[')
                .value(netops::PacketLayers::name(static_cast<netops::AppProtocol>(i)))
                .value(r.apps[i].frames)
                .value(r.apps[i].bytes)
                .close(']');
    json.close(']');
    writeTop(json, "hosts", r.hosts);
    writeTop(json, "conversations", r.conversations);
    json.close('}');
}
} // namespace eyehorus
