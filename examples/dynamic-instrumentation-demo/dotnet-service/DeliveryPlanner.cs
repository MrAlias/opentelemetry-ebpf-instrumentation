// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

namespace Shop.Delivery;

public sealed class DeliveryPlanner
{
    private static readonly TimeSpan PlanTime = TimeSpan.FromMilliseconds(4);
    private static readonly TimeSpan CourierTime = TimeSpan.FromMilliseconds(125);

    public async Task<int> EstimateDays(string speed, string region)
    {
        // Deliberate demo fault: same-day delivery asks every courier, one after the other.
        await Task.Delay(speed == "same_day" ? CourierTime : PlanTime);

        var transitDays = speed switch
        {
            "same_day" => 0,
            "express" => 1,
            _ => 3,
        };
        return region == "HI" ? transitDays + 2 : transitDays;
    }
}
