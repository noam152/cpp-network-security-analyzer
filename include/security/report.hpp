#pragma once

#include "security/alert.hpp"
#include "security/detector.hpp"

#include <ostream>

namespace security {

void print_alert(
    std::ostream& output,
    const SecurityAlert& alert
);

void print_security_report(
    std::ostream& output,
    const DetectorStatistics& statistics
);

}