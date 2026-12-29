// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCheckoutCallsEveryService(t *testing.T) {
	response := checkoutWith(t, map[string]string{
		"inventory-java":         `{"sku":"frog-plush","available":7,"price_cents":2000}`,
		"tax-c":                  `{"tax_cents":650}`,
		"shipping-cpp":           `{"shipping_cents":874}`,
		"fraud-rust":             `{"risk":10}`,
		"recommendations-python": `{"recommendations":["frog-mug"]}`,
		"loyalty-ruby":           `{"points":115}`,
		"delivery-dotnet":        `{"delivery_days":0}`,
	})

	if response.TaxCents != 650 || response.ShippingCents != 874 || response.Risk != 10 ||
		response.LoyaltyPoints != 115 || len(response.Recommendations) != 1 ||
		response.DeliveryDays == nil || *response.DeliveryDays != 0 {
		t.Fatalf("response = %+v", response)
	}
	if want := response.SubtotalCents + 650 + 874; response.TotalCents != want {
		t.Fatalf("total = %d, want %d", response.TotalCents, want)
	}
}

func TestCheckoutWithoutOptionalServices(t *testing.T) {
	response := checkoutWith(t, map[string]string{
		"inventory-java": `{"sku":"frog-plush","available":7,"price_cents":2000}`,
		"tax-c":          `{"tax_cents":650}`,
		"shipping-cpp":   `{"shipping_cents":874}`,
		"fraud-rust":     `{"risk":10}`,
	})

	if response.LoyaltyPoints != 0 || len(response.Recommendations) != 0 || response.DeliveryDays != nil {
		t.Fatalf("response = %+v", response)
	}
}

// checkoutWith answers with the body for each host, and with an error for other hosts.
func checkoutWith(t *testing.T, bodies map[string]string) checkoutResponse {
	t.Helper()
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		body, found := bodies[request.URL.Hostname()]
		status := http.StatusOK
		if !found {
			status = http.StatusInternalServerError
		}
		return &http.Response{StatusCode: status, Status: http.StatusText(status), Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	originalInventory, originalServices := inventoryClient, servicesClient
	t.Cleanup(func() { inventoryClient, servicesClient = originalInventory, originalServices })
	inventoryClient = &http.Client{Transport: transport}
	servicesClient = inventoryClient

	recorder := httptest.NewRecorder()
	checkout(recorder, httptest.NewRequest(http.MethodPost, "/checkout", strings.NewReader(`{"cart_id":"cart-1"}`)))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", recorder.Code, recorder.Body)
	}
	var response checkoutResponse
	if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil {
		t.Fatal(err)
	}
	return response
}
