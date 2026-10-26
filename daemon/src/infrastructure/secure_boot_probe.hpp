#pragma once

#include "domain/models.hpp"

namespace cps::infra {

class SecureBootProbe {
public:
    domain::SecureBootStatus probe() const;
};

} // namespace cps::infra
