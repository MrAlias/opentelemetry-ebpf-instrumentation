package main

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"time"
)

// The lengths share no factor with each other or with the coupon cycle, so that a slow value
// of one service is not mistaken for the cause of another slowdown.
var (
	regions        = []string{"WA", "CA", "HI", "OR", "NY"}
	skus           = []string{"frog-plush", "frog-plush", "frog-mug", "frog-plush", "frog-lamp", "frog-mug", "frog-plush"}
	paymentMethods = []string{"card", "card", "wallet", "card", "card", "wallet", "card", "card", "gift_card", "card", "wallet"}
	loyaltyTiers   = []string{"basic", "silver", "basic", "basic", "silver", "basic", "gold", "basic", "silver", "basic", "basic", "silver", "basic"}
	deliverySpeeds = []string{
		"standard", "express", "standard", "standard", "same_day", "standard", "express", "standard", "standard",
		"express", "standard", "standard", "same_day", "standard", "express", "standard", "standard",
	}
)

func pick(values []string, sequence int) string {
	return values[sequence%len(values)]
}

func main() {
	target := envOr("CHECKOUT_URL", "http://checkout:18080/checkout")
	interval, err := time.ParseDuration(envOr("REQUEST_INTERVAL", "250ms"))
	if err != nil {
		log.Fatal(err)
	}

	client := &http.Client{Timeout: 3 * time.Second}
	for sequence := 1; ; sequence++ {
		coupon := ""
		if sequence%4 == 0 {
			coupon = "FROG20"
		}
		body := fmt.Sprintf(
			`{"cart_id":"cart-%06d","coupon":"%s","sku":"%s","region":"%s","payment_method":"%s","loyalty_tier":"%s","delivery_speed":"%s"}`,
			sequence, coupon, pick(skus, sequence), pick(regions, sequence), pick(paymentMethods, sequence),
			pick(loyaltyTiers, sequence), pick(deliverySpeeds, sequence),
		)
		request, err := http.NewRequest(http.MethodPost, target, bytes.NewBufferString(body))
		if err == nil {
			request.Header.Set("Content-Type", "application/json")
			response, requestErr := client.Do(request)
			if requestErr == nil {
				_, _ = io.Copy(io.Discard, response.Body)
				_ = response.Body.Close()
			} else {
				log.Printf("checkout request failed: %v", requestErr)
			}
		}
		time.Sleep(interval)
	}
}

func envOr(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}
