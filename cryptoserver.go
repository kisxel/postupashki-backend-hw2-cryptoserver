package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

const (
	maxHistory      = 100
	refreshInterval = 30 * time.Second
	coinGeckoURL    = "https://api.coingecko.com/api/v3"
)

type user struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type serverError struct {
	Error string `json:"error"`
}

type tokenResponse struct {
	Token string `json:"token"`
}

type crypto struct {
	Symbol       string    `json:"symbol"`
	Name         string    `json:"name"`
	CurrentPrice float64   `json:"current_price"`
	LastUpdated  time.Time `json:"last_updated"`
}

type priceRecord struct {
	Price     float64   `json:"price"`
	Timestamp time.Time `json:"timestamp"`
}

type trackedCrypto struct {
	crypto
	id      string
	history []priceRecord
}

type priceStats struct {
	MinPrice           float64 `json:"min_price"`
	MaxPrice           float64 `json:"max_price"`
	AvgPrice           float64 `json:"avg_price"`
	PriceChange        float64 `json:"price_change"`
	PriceChangePercent float64 `json:"price_change_percent"`
	RecordsCount       int     `json:"records_count"`
}

type coinInfo struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Symbol string `json:"symbol"`
}

type coinPrice struct {
	USD *float64 `json:"usd"`
}

type coinGecko struct {
	client  *http.Client
	baseURL string
	apiKey  string
	mu      sync.Mutex
	coins   map[string]coinInfo
}

type server struct {
	usersMu        sync.RWMutex
	passwordHashes map[string][]byte
	tokenKey       []byte

	cryptoMu sync.RWMutex
	cryptos  map[string]*trackedCrypto
	prices   *coinGecko
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	resp, err := json.Marshal(value)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, err = w.Write(resp)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, serverError{Error: message})
}

func readJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		return err
	}
	return json.Unmarshal(body, dst)
}

func (s *server) token(username string) (string, error) {
	claims := jwt.RegisteredClaims{
		Subject:   username,
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(24 * time.Hour)),
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(s.tokenKey)
}

func (s *server) authRegister(w http.ResponseWriter, r *http.Request) {
	var input user
	err := readJSON(w, r, &input)
	if err != nil || strings.TrimSpace(input.Username) == "" || input.Password == "" {
		writeError(w, http.StatusBadRequest, "Bad Request")
		return
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(input.Password), bcrypt.DefaultCost)
	if errors.Is(err, bcrypt.ErrPasswordTooLong) {
		writeError(w, http.StatusBadRequest, "Password exceeds 72 bytes")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Could not hash password")
		return
	}

	token, err := s.token(input.Username)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Could not create token")
		return
	}
	s.usersMu.Lock()
	_, exists := s.passwordHashes[input.Username]
	if !exists {
		s.passwordHashes[input.Username] = hash
	}
	s.usersMu.Unlock()
	if exists {
		writeError(w, http.StatusConflict, "User already exists")
		return
	}
	writeJSON(w, http.StatusCreated, tokenResponse{Token: token})
}

func (s *server) authLogin(w http.ResponseWriter, r *http.Request) {
	var input user
	err := readJSON(w, r, &input)
	if err != nil || strings.TrimSpace(input.Username) == "" || input.Password == "" {
		writeError(w, http.StatusBadRequest, "Bad Request")
		return
	}

	s.usersMu.RLock()
	hash := s.passwordHashes[input.Username]
	s.usersMu.RUnlock()
	if bcrypt.CompareHashAndPassword(hash, []byte(input.Password)) != nil {
		writeError(w, http.StatusUnauthorized, "Invalid username or password")
		return
	}

	token, err := s.token(input.Username)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Could not create token")
		return
	}
	writeJSON(w, http.StatusOK, tokenResponse{Token: token})
}

func (s *server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		auth := strings.Fields(r.Header.Get("Authorization"))
		if len(auth) != 2 || !strings.EqualFold(auth[0], "Bearer") {
			writeError(w, http.StatusUnauthorized, "Unauthorized")
			return
		}
		claims := &jwt.RegisteredClaims{}
		_, err := jwt.ParseWithClaims(auth[1], claims, func(_ *jwt.Token) (any, error) {
			return s.tokenKey, nil
		}, jwt.WithValidMethods([]string{"HS256"}), jwt.WithExpirationRequired())
		if err != nil || claims.Subject == "" {
			writeError(w, http.StatusUnauthorized, "Unauthorized")
			return
		}
		next(w, r)
	}
}

func (g *coinGecko) getJSON(ctx context.Context, path string, query url.Values, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, g.baseURL+path+"?"+query.Encode(), nil)
	if err != nil {
		return err
	}
	if g.apiKey != "" {
		req.Header.Set("x-cg-demo-api-key", g.apiKey)
	}
	resp, err := g.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("CoinGecko %s: %s", path, resp.Status)
	}
	return json.NewDecoder(resp.Body).Decode(dst)
}

var errUnknownCoin = errors.New("unknown cryptocurrency symbol")

func (g *coinGecko) findCoin(ctx context.Context, symbol string) (coinInfo, error) {
	g.mu.Lock()
	coin, found := g.coins[symbol]
	g.mu.Unlock()
	if found {
		return coin, nil
	}

	var result struct {
		Coins []coinInfo `json:"coins"`
	}
	err := g.getJSON(ctx, "/search", url.Values{"query": {symbol}}, &result)
	if err != nil {
		return coinInfo{}, err
	}
	coin, found = findSymbol(result.Coins, symbol)
	if !found {
		var coins []coinInfo
		err = g.getJSON(ctx, "/coins/list", nil, &coins)
		if err != nil {
			return coinInfo{}, err
		}
		coin, found = findSymbol(coins, symbol)
		if !found {
			return coinInfo{}, errUnknownCoin
		}
	}

	g.mu.Lock()
	g.coins[symbol] = coin
	g.mu.Unlock()
	return coin, nil
}

func findSymbol(coins []coinInfo, symbol string) (coinInfo, bool) {
	for _, coin := range coins {
		if coin.ID != "" && strings.EqualFold(coin.Symbol, symbol) {
			return coin, true
		}
	}
	return coinInfo{}, false
}

func (g *coinGecko) getPrices(ctx context.Context, ids []string) (map[string]coinPrice, error) {
	var result map[string]coinPrice
	query := url.Values{"ids": {strings.Join(ids, ",")}, "vs_currencies": {"usd"}}
	err := g.getJSON(ctx, "/simple/price", query, &result)
	return result, err
}

func normalizeSymbol(symbol string) string {
	return strings.ToUpper(strings.TrimSpace(symbol))
}

func (c *trackedCrypto) addPrice(price float64, now time.Time) {
	c.CurrentPrice = price
	c.LastUpdated = now
	if len(c.history) == maxHistory {
		copy(c.history, c.history[1:])
		c.history = c.history[:maxHistory-1]
	}
	c.history = append(c.history, priceRecord{Price: price, Timestamp: now})
}

func (s *server) addCrypto(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Symbol string `json:"symbol"`
	}
	err := readJSON(w, r, &input)
	symbol := normalizeSymbol(input.Symbol)
	if err != nil || symbol == "" {
		writeError(w, http.StatusBadRequest, "Bad Request")
		return
	}

	s.cryptoMu.RLock()
	_, exists := s.cryptos[symbol]
	s.cryptoMu.RUnlock()
	if exists {
		writeError(w, http.StatusConflict, "Cryptocurrency already tracked")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	info, err := s.prices.findCoin(ctx, symbol)
	if errors.Is(err, errUnknownCoin) {
		writeError(w, http.StatusBadRequest, "Unknown cryptocurrency")
		return
	}
	if err != nil {
		priceError(w, err)
		return
	}
	prices, err := s.prices.getPrices(ctx, []string{info.ID})
	if err != nil {
		priceError(w, err)
		return
	}
	price := prices[info.ID].USD
	if price == nil {
		priceError(w, fmt.Errorf("no USD price for %s", info.ID))
		return
	}

	coin := &trackedCrypto{crypto: crypto{Symbol: symbol, Name: info.Name}, id: info.ID}
	coin.addPrice(*price, time.Now().UTC())
	result := coin.crypto
	s.cryptoMu.Lock()
	_, exists = s.cryptos[symbol]
	if !exists {
		s.cryptos[symbol] = coin
	}
	s.cryptoMu.Unlock()
	if exists {
		writeError(w, http.StatusConflict, "Cryptocurrency already tracked")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]crypto{"crypto": result})
}

func priceError(w http.ResponseWriter, err error) {
	fmt.Fprintln(os.Stderr, err)
	writeError(w, http.StatusInternalServerError, "Could not get price from CoinGecko")
}

func (s *server) listCryptos(w http.ResponseWriter, r *http.Request) {
	s.cryptoMu.RLock()
	coins := make([]crypto, 0, len(s.cryptos))
	for _, coin := range s.cryptos {
		coins = append(coins, coin.crypto)
	}
	s.cryptoMu.RUnlock()

	sort.Slice(coins, func(i, j int) bool {
		return coins[i].Symbol < coins[j].Symbol
	})
	writeJSON(w, http.StatusOK, map[string][]crypto{"cryptos": coins})
}

func (s *server) getCrypto(w http.ResponseWriter, r *http.Request) {
	symbol := normalizeSymbol(r.PathValue("symbol"))
	s.cryptoMu.RLock()
	coin := s.cryptos[symbol]
	if coin == nil {
		s.cryptoMu.RUnlock()
		writeError(w, http.StatusNotFound, "Cryptocurrency not found")
		return
	}
	result := coin.crypto
	s.cryptoMu.RUnlock()
	writeJSON(w, http.StatusOK, result)
}

func (s *server) deleteCrypto(w http.ResponseWriter, r *http.Request) {
	symbol := normalizeSymbol(r.PathValue("symbol"))
	s.cryptoMu.Lock()
	_, exists := s.cryptos[symbol]
	delete(s.cryptos, symbol)
	s.cryptoMu.Unlock()
	if !exists {
		writeError(w, http.StatusNotFound, "Cryptocurrency not found")
		return
	}
	writeJSON(w, http.StatusOK, struct{}{})
}

func (s *server) refreshCrypto(w http.ResponseWriter, r *http.Request) {
	symbol := normalizeSymbol(r.PathValue("symbol"))
	s.cryptoMu.RLock()
	coin := s.cryptos[symbol]
	s.cryptoMu.RUnlock()
	if coin == nil {
		writeError(w, http.StatusNotFound, "Cryptocurrency not found")
		return
	}
	prices, err := s.prices.getPrices(r.Context(), []string{coin.id})
	if err != nil {
		priceError(w, err)
		return
	}
	price := prices[coin.id].USD
	if price == nil {
		priceError(w, fmt.Errorf("no USD price for %s", coin.id))
		return
	}

	s.cryptoMu.Lock()
	if s.cryptos[symbol] != coin {
		s.cryptoMu.Unlock()
		writeError(w, http.StatusNotFound, "Cryptocurrency not found")
		return
	}
	coin.addPrice(*price, time.Now().UTC())
	result := coin.crypto
	s.cryptoMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]crypto{"crypto": result})
}

func (s *server) cryptoHistory(w http.ResponseWriter, r *http.Request) {
	symbol := normalizeSymbol(r.PathValue("symbol"))
	s.cryptoMu.RLock()
	coin := s.cryptos[symbol]
	if coin == nil {
		s.cryptoMu.RUnlock()
		writeError(w, http.StatusNotFound, "Cryptocurrency not found")
		return
	}
	history := append([]priceRecord(nil), coin.history...)
	s.cryptoMu.RUnlock()
	writeJSON(w, http.StatusOK, struct {
		Symbol  string        `json:"symbol"`
		History []priceRecord `json:"history"`
	}{Symbol: symbol, History: history})
}

func calculateStats(history []priceRecord) priceStats {
	first := history[0].Price
	stats := priceStats{MinPrice: first, MaxPrice: first, RecordsCount: len(history)}
	var total float64
	for _, record := range history {
		stats.MinPrice = min(stats.MinPrice, record.Price)
		stats.MaxPrice = max(stats.MaxPrice, record.Price)
		total += record.Price
	}
	stats.AvgPrice = total / float64(stats.RecordsCount)
	stats.PriceChange = history[len(history)-1].Price - first
	if first != 0 {
		stats.PriceChangePercent = stats.PriceChange / first * 100
	}
	return stats
}

func (s *server) cryptoStats(w http.ResponseWriter, r *http.Request) {
	symbol := normalizeSymbol(r.PathValue("symbol"))
	s.cryptoMu.RLock()
	coin := s.cryptos[symbol]
	if coin == nil {
		s.cryptoMu.RUnlock()
		writeError(w, http.StatusNotFound, "Cryptocurrency not found")
		return
	}
	price := coin.CurrentPrice
	stats := calculateStats(coin.history)
	s.cryptoMu.RUnlock()
	writeJSON(w, http.StatusOK, struct {
		Symbol       string     `json:"symbol"`
		CurrentPrice float64    `json:"current_price"`
		Stats        priceStats `json:"stats"`
	}{Symbol: symbol, CurrentPrice: price, Stats: stats})
}

func (s *server) refreshPrices() {
	s.cryptoMu.RLock()
	coins := make([]*trackedCrypto, 0, len(s.cryptos))
	for _, coin := range s.cryptos {
		coins = append(coins, coin)
	}
	s.cryptoMu.RUnlock()

	// Keep each batch below CoinGecko's limit on IDs per request.
	for start := 0; start < len(coins); start += 100 {
		batch := coins[start:min(start+100, len(coins))]
		ids := make([]string, 0, len(batch))
		for _, coin := range batch {
			ids = append(ids, coin.id)
		}
		prices, err := s.prices.getPrices(context.Background(), ids)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			continue
		}

		s.cryptoMu.Lock()
		now := time.Now().UTC()
		for _, coin := range batch {
			price := prices[coin.id].USD
			if price != nil && s.cryptos[coin.Symbol] == coin {
				coin.addPrice(*price, now)
			}
		}
		s.cryptoMu.Unlock()
	}
}

func runServer() error {
	key := make([]byte, 32)
	_, err := rand.Read(key)
	if err != nil {
		return err
	}
	baseURL := os.Getenv("COINGECKO_BASE_URL")
	if baseURL == "" {
		baseURL = coinGeckoURL
	}
	s := &server{
		passwordHashes: make(map[string][]byte),
		tokenKey:       key,
		cryptos:        make(map[string]*trackedCrypto),
		prices: &coinGecko{
			client:  &http.Client{Timeout: 4 * time.Second},
			baseURL: strings.TrimRight(baseURL, "/"),
			apiKey:  os.Getenv("COINGECKO_API_KEY"),
			coins:   make(map[string]coinInfo),
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /auth/register", s.authRegister)
	mux.HandleFunc("POST /auth/login", s.authLogin)
	mux.HandleFunc("POST /crypto", s.requireAuth(s.addCrypto))
	mux.HandleFunc("GET /crypto", s.requireAuth(s.listCryptos))
	mux.HandleFunc("GET /crypto/{symbol}", s.requireAuth(s.getCrypto))
	mux.HandleFunc("DELETE /crypto/{symbol}", s.requireAuth(s.deleteCrypto))
	mux.HandleFunc("PUT /crypto/{symbol}/refresh", s.requireAuth(s.refreshCrypto))
	mux.HandleFunc("GET /crypto/{symbol}/history", s.requireAuth(s.cryptoHistory))
	mux.HandleFunc("GET /crypto/{symbol}/stats", s.requireAuth(s.cryptoStats))

	ticker := time.NewTicker(refreshInterval)
	defer ticker.Stop()
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			select {
			case <-ticker.C:
				s.refreshPrices()
			case <-done:
				return
			}
		}
	}()
	return http.ListenAndServe(":8080", mux)
}

func main() {
	err := runServer()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
