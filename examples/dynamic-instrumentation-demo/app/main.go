package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"time"
)

type checkoutRequest struct {
	CartID        string `json:"cart_id"`
	Coupon        string `json:"coupon"`
	SKU           string `json:"sku"`
	Region        string `json:"region"`
	PaymentMethod string `json:"payment_method"`
	LoyaltyTier   string `json:"loyalty_tier"`
	DeliverySpeed string `json:"delivery_speed"`
}

type checkoutResponse struct {
	CartID          string   `json:"cart_id"`
	Coupon          string   `json:"coupon,omitempty"`
	SubtotalCents   int64    `json:"subtotal_cents"`
	TaxCents        int64    `json:"tax_cents"`
	ShippingCents   int64    `json:"shipping_cents"`
	TotalCents      int64    `json:"total_cents"`
	Risk            int64    `json:"risk"`
	LoyaltyPoints   int64    `json:"loyalty_points,omitempty"`
	Recommendations []string `json:"recommendations,omitempty"`
	DeliveryDays    *int64   `json:"delivery_days,omitempty"`
	DurationMS      int64    `json:"duration_ms"`
}

type inventoryProduct struct {
	SKU        string `json:"sku"`
	Available  int    `json:"available"`
	PriceCents int64  `json:"price_cents"`
}

const unitsPerCart = 5

var inventoryClient = &http.Client{Timeout: 2 * time.Second}

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "18080"
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /checkout", checkout)

	server := &http.Server{
		Addr:              ":" + port,
		Handler:           mux,
		ReadHeaderTimeout: 2 * time.Second,
	}
	log.Printf("checkout listening on %s", server.Addr)
	log.Fatal(server.ListenAndServe())
}

func checkout(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	var request checkoutRequest
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if err := validateCart(request.CartID); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	setDefaults(&request)
	product, err := fetchInventory(r.Context(), request.SKU)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}

	subtotal := calculateSubtotal(request.CartID, product.PriceCents)
	discounted := applyCoupon(request.Coupon, subtotal)
	tax, err := fetchTax(r.Context(), request.Region, discounted)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	shipping, err := fetchShipping(r.Context(), request.Region, unitsPerCart)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	total := discounted + tax + shipping
	risk, err := fetchRisk(r.Context(), request.PaymentMethod, total)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	if err := chargePayment(request.CartID, total); err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}

	// A checkout succeeds without its extras.
	points, err := fetchLoyaltyPoints(r.Context(), request.LoyaltyTier, total)
	if err != nil {
		log.Printf("loyalty points unavailable: %v", err)
	}
	recommendations, err := fetchRecommendations(r.Context(), request.SKU)
	if err != nil {
		log.Printf("recommendations unavailable: %v", err)
	}
	deliveryDays, err := fetchDeliveryDays(r.Context(), request.DeliverySpeed, request.Region)
	if err != nil {
		log.Printf("delivery estimate unavailable: %v", err)
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(checkoutResponse{
		CartID: request.CartID, Coupon: request.Coupon,
		SubtotalCents: subtotal, TaxCents: tax, ShippingCents: shipping, TotalCents: total,
		Risk: risk, LoyaltyPoints: points, Recommendations: recommendations, DeliveryDays: deliveryDays,
		DurationMS: time.Since(started).Milliseconds(),
	})
}

func setDefaults(request *checkoutRequest) {
	request.SKU = cmp.Or(request.SKU, "frog-plush")
	request.Region = cmp.Or(request.Region, "WA")
	request.PaymentMethod = cmp.Or(request.PaymentMethod, "card")
	request.LoyaltyTier = cmp.Or(request.LoyaltyTier, "basic")
	request.DeliverySpeed = cmp.Or(request.DeliverySpeed, "standard")
}

//go:noinline
func fetchInventory(ctx context.Context, sku string) (inventoryProduct, error) {
	endpoint := os.Getenv("JAVA_INVENTORY_URL")
	if endpoint == "" {
		endpoint = "http://inventory-java:18082/availability"
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"?sku="+url.QueryEscape(sku), nil)
	if err != nil {
		return inventoryProduct{}, err
	}
	response, err := inventoryClient.Do(request)
	if err != nil {
		return inventoryProduct{}, fmt.Errorf("inventory lookup failed: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, response.Body)
		return inventoryProduct{}, fmt.Errorf("inventory lookup returned %s", response.Status)
	}
	var product inventoryProduct
	if err := json.NewDecoder(response.Body).Decode(&product); err != nil {
		return inventoryProduct{}, fmt.Errorf("decode inventory response: %w", err)
	}
	return product, nil
}

//go:noinline
func validateCart(cartID string) error {
	time.Sleep(8 * time.Millisecond)
	if cartID == "" {
		return errors.New("cart_id is required")
	}
	return nil
}

//go:noinline
func calculateSubtotal(cartID string, unitPriceCents int64) int64 {
	time.Sleep(12 * time.Millisecond)
	return unitPriceCents*unitsPerCart + int64(len(cartID))
}

//go:noinline
func applyCoupon(code string, subtotal int64) int64 {
	if code == "" {
		return subtotal
	}

	// Deliberate demo fault: a synchronous remote coupon lookup on every request.
	time.Sleep(900 * time.Millisecond)
	if code == "FROG20" {
		return subtotal * 80 / 100
	}
	return subtotal
}

//go:noinline
func chargePayment(cartID string, total int64) error {
	time.Sleep(18 * time.Millisecond)
	if total <= 0 {
		return fmt.Errorf("invalid total for cart %s", cartID)
	}
	return nil
}
