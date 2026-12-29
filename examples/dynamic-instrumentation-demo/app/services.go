// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
)

var servicesClient = &http.Client{Timeout: inventoryClient.Timeout}

//go:noinline
func fetchTax(ctx context.Context, region string, amountCents int64) (int64, error) {
	var tax struct {
		Cents int64 `json:"tax_cents"`
	}
	err := getJSON(ctx, cmp.Or(os.Getenv("TAX_URL"), "http://tax-c:18086/taxes"), url.Values{
		"region": {region}, "amount_cents": {strconv.FormatInt(amountCents, 10)},
	}, &tax)
	return tax.Cents, err
}

//go:noinline
func fetchShipping(ctx context.Context, region string, units int64) (int64, error) {
	var quote struct {
		Cents int64 `json:"shipping_cents"`
	}
	err := getJSON(ctx, cmp.Or(os.Getenv("SHIPPING_URL"), "http://shipping-cpp:18087/quote"), url.Values{
		"region": {region}, "units": {strconv.FormatInt(units, 10)},
	}, &quote)
	return quote.Cents, err
}

//go:noinline
func fetchRisk(ctx context.Context, paymentMethod string, totalCents int64) (int64, error) {
	var score struct {
		Risk int64 `json:"risk"`
	}
	err := getJSON(ctx, cmp.Or(os.Getenv("FRAUD_URL"), "http://fraud-rust:18088/score"), url.Values{
		"payment_method": {paymentMethod}, "total_cents": {strconv.FormatInt(totalCents, 10)},
	}, &score)
	return score.Risk, err
}

//go:noinline
func fetchRecommendations(ctx context.Context, sku string) ([]string, error) {
	var result struct {
		SKUs []string `json:"recommendations"`
	}
	err := getJSON(ctx, cmp.Or(os.Getenv("RECOMMENDATIONS_URL"), "http://recommendations-python:18089/recommendations"), url.Values{
		"sku": {sku}, "limit": {"2"},
	}, &result)
	return result.SKUs, err
}

//go:noinline
func fetchLoyaltyPoints(ctx context.Context, tier string, totalCents int64) (int64, error) {
	var loyalty struct {
		Points int64 `json:"points"`
	}
	err := getJSON(ctx, cmp.Or(os.Getenv("LOYALTY_URL"), "http://loyalty-ruby:18090/points"), url.Values{
		"tier": {tier}, "total_cents": {strconv.FormatInt(totalCents, 10)},
	}, &loyalty)
	return loyalty.Points, err
}

// fetchDeliveryDays returns nil without an estimate, because zero means today.
//
//go:noinline
func fetchDeliveryDays(ctx context.Context, speed, region string) (*int64, error) {
	var estimate struct {
		Days *int64 `json:"delivery_days"`
	}
	err := getJSON(ctx, cmp.Or(os.Getenv("DELIVERY_URL"), "http://delivery-dotnet:18091/delivery"), url.Values{
		"speed": {speed}, "region": {region},
	}, &estimate)
	return estimate.Days, err
}

func getJSON(ctx context.Context, endpoint string, query url.Values, result any) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"?"+query.Encode(), nil)
	if err != nil {
		return err
	}
	response, err := servicesClient.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, response.Body)
		return fmt.Errorf("%s returned %s", endpoint, response.Status)
	}
	if err := json.NewDecoder(response.Body).Decode(result); err != nil {
		return fmt.Errorf("decode response of %s: %w", endpoint, err)
	}
	return nil
}
