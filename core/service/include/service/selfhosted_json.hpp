#pragma once
#include <string>
#include <string_view>
#include "awgcore/ports/i_ssh_transport.hpp"

namespace awgcore::service {

std::string execute_selfhosted_json(ports::ISshTransport& ssh, std::string_view req_json);

}  // namespace awgcore::service
