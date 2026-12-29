# Copyright The OpenTelemetry Authors
# SPDX-License-Identifier: Apache-2.0

module Loyalty
  class Program
    MULTIPLIERS = { "basic" => 1, "silver" => 2, "gold" => 3 }.freeze

    def points(tier, total_cents)
      # Deliberate demo fault: gold members wait for a recount of their history.
      sleep(tier == "gold" ? 0.11 : 0.004)
      total_cents / 100 * MULTIPLIERS.fetch(tier, 1)
    end
  end
end
