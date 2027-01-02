#pragma once
#include "eye_horus/AssetGraph.h"
#include "eye_horus/Json.h"
#include "eye_horus/SocDesk.h"
#include <set>
#include <string>
#include <vector>

namespace eyehorus {
// The five functions of Eye Horus, in the order of the work.
enum class FlowStage { Collect, Detect, Assess, Respond, Advise };
class FlowPart { // one block of a function
public:
    enum class State { On, Off, Failing };
    std::string titleVi, titleEn, page; // page: where it is used and turned on
    State state = State::Off;
};
class FlowTask { // what a person should do next about one device
public:
    FlowStage stage = FlowStage::Collect;
    std::string action; // case, scan, fix or monitor
    std::string asset, name, address, caseId;
    std::string vi, en;
    Severity severity = Severity::Low;
    Proof proof = {};
};
class WorkflowState {
public:
    std::set<std::string> connected, failing; // ids of HubClients::systems()
    bool siem = false, snmp = false, scanner = false, oasm = false;
};
// Sorts what Eye Horus knows by function and finds the next step for each device. It only
// suggests: nothing here starts a scan or changes anything.
class Workflow {
public:
    Workflow(const std::vector<LinkedAsset>& assets, const std::vector<SocCase>& cases,
             WorkflowState state);
    const std::vector<FlowTask>& tasks() const { // most urgent first, one for each device
        return tasks_;
    }
    std::vector<FlowPart> parts(FlowStage stage) const;
    static const char* stageId(FlowStage stage);
    static std::string stageName(FlowStage stage, bool vi);
    void write(Json& json) const;

private:
    WorkflowState state_;
    std::vector<FlowTask> tasks_;
};
} // namespace eyehorus
