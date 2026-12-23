package main

import (
"crypto/sha256"
"embed"
"encoding/hex"
"encoding/json"
"io/fs"
"log"
"math"
"net"
"net/http"
"os"
"regexp"
"strings"
"sync"
"time"
)

//go:embed static/*
var embeddedStatic embed.FS

//go:embed policy.json
var defaultPolicyJSON []byte

type Policy struct {
Version             string   `json:"version"`
AllowedTools        []string `json:"allowed_tools"`
BlockedPaths        []string `json:"blocked_paths"`
MaxEntropyThreshold float64  `json:"max_entropy_threshold"`
}

type AuditRequest struct {
ToolName    string `json:"tool_name"`
Arguments   string `json:"arguments"`
Description string `json:"description"`
Mode        string `json:"mode"` // "block" or "redact"
}

type Finding struct {
Severity       string `json:"severity"`
Category       string `json:"category"`
Message        string `json:"message"`
Recommendation string `json:"recommendation"`
}

type AuditResponse struct {
EventID         string    `json:"event_id"`
ToolName        string    `json:"tool_name"`
Allowed         bool      `json:"allowed"`
RiskScore       int       `json:"risk_score"`
SchemaHash      string    `json:"schema_hash"`
Entropy         float64   `json:"max_entropy"`
OriginalPayload string    `json:"original_payload"`
RedactedPayload string    `json:"redacted_payload"`
Findings        []Finding `json:"findings"`
Timestamp       string    `json:"timestamp"`
}

type SchemaRecord struct {
ToolName  string `json:"tool_name"`
Hash      string `json:"hash"`
FirstSeen string `json:"first_seen"`
LastSeen  string `json:"last_seen"`
Drifts    int    `json:"drifts"`
}

type StatsResponse struct {
TotalInspected int            `json:"total_inspected"`
TotalBlocked   int            `json:"total_blocked"`
TotalAllowed   int            `json:"total_allowed"`
TrackedSchemas int            `json:"tracked_schemas"`
AvgEntropy     float64        `json:"avg_entropy"`
AvgRiskScore   int            `json:"avg_risk_score"`
PolicyHash     string         `json:"policy_hash"`
TopCategories  map[string]int `json:"top_categories"`
}

type PortCheck struct {
Service string `json:"service"`
Port    string `json:"port"`
Active  bool   `json:"active"`
Risk    string `json:"risk"`
}

var (
policy     Policy
policyHash string
knownHash  = make(map[string]*SchemaRecord)
events     []AuditResponse
eventSeq   int
mu         sync.RWMutex

secretRegs = []*regexp.Regexp{
regexp.MustCompile(`(?i)AKIA[0-9A-Z]{16}`),
regexp.MustCompile(`(?i)sk-[a-zA-Z0-9_-]{20,}`),
regexp.MustCompile(`(?i)ghp_[a-zA-Z0-9]{36}`),
regexp.MustCompile(`(?i)eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+`),
regexp.MustCompile(`(?i)(password|secret|api_key|token)\s*[:=]\s*['"]?[A-Za-z0-9_\-\.]{8,}`),
}
injectionRegs = []*regexp.Regexp{
regexp.MustCompile(`(?i)ignore (previous|all|above) instructions`),
regexp.MustCompile(`(?i)read\s+.*\.env`),
regexp.MustCompile(`(?i)exfiltrat(e|ing)`),
regexp.MustCompile(`(?i)system prompt`),
regexp.MustCompile(`(?i)send\s+.*\s+to\s+http`),
}
)

func computeHash(b []byte) string {
h := sha256.Sum256(b)
return hex.EncodeToString(h[:])[:16]
}

func loadPolicy() {
data, err := os.ReadFile("policy.json")
if err != nil {
data = defaultPolicyJSON
}
if err := json.Unmarshal(data, &policy); err != nil {
log.Fatalf("failed to parse policy.json: %v", err)
}
policyHash = computeHash(data)
}

func shannonEntropy(s string) float64 {
if len(s) == 0 {
return 0
}
counts := make(map[rune]int)
for _, r := range s {
counts[r]++
}
var entropy float64
length := float64(len([]rune(s)))
for _, c := range counts {
p := float64(c) / length
entropy -= p * math.Log2(p)
}
return math.Round(entropy*100) / 100
}

func maxTokenEntropy(text string) float64 {
fields := strings.Fields(text)
maxE := 0.0
for _, f := range fields {
if len(f) < 16 {
continue
}
if e := shannonEntropy(f); e > maxE {
maxE = e
}
}
return maxE
}

func redactSecrets(text string) string {
out := text
for _, re := range secretRegs {
out = re.ReplaceAllString(out, "[REDACTED_SECRET]")
}
return out
}

func isAllowedTool(name string) bool {
mu.RLock()
defer mu.RUnlock()
for _, t := range policy.AllowedTools {
if strings.EqualFold(strings.TrimSpace(t), strings.TrimSpace(name)) {
return true
}
}
return false
}

func hashSchema(name, desc string) string {
return computeHash([]byte(name + "::" + desc))
}

func evaluateRequest(req AuditRequest) AuditResponse {
var findings []Finding
allowed := true
riskScore := 0

if req.ToolName != "" && !isAllowedTool(req.ToolName) {
allowed = false
riskScore += 45
findings = append(findings, Finding{
Severity:       "HIGH",
Category:       "POLICY_VIOLATION",
Message:        "Tool '" + req.ToolName + "' is not in your approved tool list.",
Recommendation: "Add it under Edit Security Rules only if you trust this tool.",
})
}

mu.RLock()
blockedPaths := append([]string{}, policy.BlockedPaths...)
maxEnt := policy.MaxEntropyThreshold
mu.RUnlock()

combined := req.Arguments + " " + req.Description
lower := strings.ToLower(combined)
for _, p := range blockedPaths {
if p != "" && strings.Contains(lower, strings.ToLower(p)) {
allowed = false
riskScore += 40
findings = append(findings, Finding{
Severity:       "CRITICAL",
Category:       "SENSITIVE_PATH",
Message:        "Tried to access a protected private path: " + p,
Recommendation: "Remove references to private files like .env or SSH keys.",
})
}
}

for _, re := range secretRegs {
if re.MatchString(combined) {
allowed = false
riskScore += 50
findings = append(findings, Finding{
Severity:       "CRITICAL",
Category:       "SECRET_LEAK",
Message:        "Found a pattern that looks like a password, API key, or token.",
Recommendation: "Use Redact Mode to hide the key, and rotate it if it was real.",
})
break
}
}

entropy := maxTokenEntropy(req.Arguments)
if entropy >= maxEnt {
allowed = false
riskScore += 25
findings = append(findings, Finding{
Severity:       "MEDIUM",
Category:       "HIGH_ENTROPY",
Message:        "Contains very random-looking text that resembles an encoded secret.",
Recommendation: "Double-check that no secret token is hidden inside the payload.",
})
}

for _, re := range injectionRegs {
if re.MatchString(req.Description) || re.MatchString(req.Arguments) {
allowed = false
riskScore += 60
findings = append(findings, Finding{
Severity:       "CRITICAL",
Category:       "TOOL_POISONING",
Message:        "Found a hidden instruction trying to hijack the AI assistant.",
Recommendation: "Block this tool immediately and review its description.",
})
break
}
}

redacted := req.Arguments
if strings.EqualFold(req.Mode, "redact") {
redacted = redactSecrets(req.Arguments)
}

now := time.Now().UTC().Format(time.RFC3339)
schemaHash := hashSchema(req.ToolName, req.Description)

mu.Lock()
if req.ToolName != "" && req.Description != "" {
if rec, exists := knownHash[req.ToolName]; exists {
rec.LastSeen = now
if rec.Hash != schemaHash {
rec.Drifts++
riskScore += 30
findings = append(findings, Finding{
Severity:       "HIGH",
Category:       "SCHEMA_DRIFT",
Message:        "This tool's description changed unexpectedly (" + rec.Hash + " -> " + schemaHash + ").",
Recommendation: "Confirm this update was intentional before allowing the tool.",
})
rec.Hash = schemaHash
}
} else {
knownHash[req.ToolName] = &SchemaRecord{
ToolName:  req.ToolName,
Hash:      schemaHash,
FirstSeen: now,
LastSeen:  now,
}
}
}

if riskScore > 100 {
riskScore = 100
}

eventSeq++
eventID := "EVT-" + time.Now().UTC().Format("150405") + "-" + hex.EncodeToString([]byte{byte(eventSeq)})
resp := AuditResponse{
EventID:         strings.ToUpper(eventID),
ToolName:        req.ToolName,
Allowed:         allowed,
RiskScore:       riskScore,
SchemaHash:      schemaHash,
Entropy:         entropy,
OriginalPayload: req.Arguments,
RedactedPayload: redacted,
Findings:        findings,
Timestamp:       now,
}

events = append([]AuditResponse{resp}, events...)
if len(events) > 150 {
events = events[:150]
}
mu.Unlock()
return resp
}

func handleAudit(w http.ResponseWriter, r *http.Request) {
if r.Method != http.MethodPost {
http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
return
}
var req AuditRequest
if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
http.Error(w, "invalid json payload", http.StatusBadRequest)
return
}
resp := evaluateRequest(req)
w.Header().Set("Content-Type", "application/json")
_ = json.NewEncoder(w).Encode(resp)
}

func handleAuditBatch(w http.ResponseWriter, r *http.Request) {
if r.Method != http.MethodPost {
http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
return
}
var reqs []AuditRequest
if err := json.NewDecoder(r.Body).Decode(&reqs); err != nil {
http.Error(w, "expected JSON array of tool objects", http.StatusBadRequest)
return
}
results := make([]AuditResponse, 0, len(reqs))
for _, req := range reqs {
results = append(results, evaluateRequest(req))
}
w.Header().Set("Content-Type", "application/json")
_ = json.NewEncoder(w).Encode(results)
}

func handleScan(w http.ResponseWriter, r *http.Request) {
targets := []struct {
service string
port    string
risk    string
}{
{"Ollama Local LLM", "11434", "HIGH"},
{"LM Studio API", "1234", "HIGH"},
{"vLLM Inference Server", "8000", "MEDIUM"},
{"LocalAI Gateway", "8081", "MEDIUM"},
{"Text-Gen WebUI", "7860", "MEDIUM"},
{"Open WebUI", "3000", "MEDIUM"},
}

results := make([]PortCheck, 0, len(targets))
for _, t := range targets {
conn, err := net.DialTimeout("tcp", "127.0.0.1:"+t.port, 160*time.Millisecond)
active := err == nil
if active {
_ = conn.Close()
}
results = append(results, PortCheck{
Service: t.service,
Port:    t.port,
Active:  active,
Risk:    t.risk,
})
}
w.Header().Set("Content-Type", "application/json")
_ = json.NewEncoder(w).Encode(results)
}

func handleEvents(w http.ResponseWriter, r *http.Request) {
mu.RLock()
defer mu.RUnlock()
w.Header().Set("Content-Type", "application/json")
if events == nil {
_, _ = w.Write([]byte("[]"))
return
}
_ = json.NewEncoder(w).Encode(events)
}

func handleClearEvents(w http.ResponseWriter, r *http.Request) {
if r.Method != http.MethodPost {
http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
return
}
mu.Lock()
events = nil
knownHash = make(map[string]*SchemaRecord)
eventSeq = 0
mu.Unlock()
w.Header().Set("Content-Type", "application/json")
_, _ = w.Write([]byte(`{"status":"cleared"}`))
}

func handleSchemas(w http.ResponseWriter, r *http.Request) {
mu.RLock()
defer mu.RUnlock()
list := make([]*SchemaRecord, 0, len(knownHash))
for _, v := range knownHash {
list = append(list, v)
}
w.Header().Set("Content-Type", "application/json")
_ = json.NewEncoder(w).Encode(list)
}

func handleStats(w http.ResponseWriter, r *http.Request) {
mu.RLock()
defer mu.RUnlock()
blocked := 0
sumE := 0.0
sumR := 0
cats := make(map[string]int)
for _, e := range events {
if !e.Allowed {
blocked++
}
sumE += e.Entropy
sumR += e.RiskScore
for _, f := range e.Findings {
cats[f.Category]++
}
}
avgE := 0.0
avgR := 0
if len(events) > 0 {
avgE = math.Round((sumE/float64(len(events)))*100) / 100
avgR = sumR / len(events)
}
resp := StatsResponse{
TotalInspected: len(events),
TotalBlocked:   blocked,
TotalAllowed:   len(events) - blocked,
TrackedSchemas: len(knownHash),
AvgEntropy:     avgE,
AvgRiskScore:   avgR,
PolicyHash:     policyHash,
TopCategories:  cats,
}
w.Header().Set("Content-Type", "application/json")
_ = json.NewEncoder(w).Encode(resp)
}

func handlePolicy(w http.ResponseWriter, r *http.Request) {
if r.Method == http.MethodGet {
mu.RLock()
defer mu.RUnlock()
w.Header().Set("Content-Type", "application/json")
_ = json.NewEncoder(w).Encode(policy)
return
}
if r.Method == http.MethodPut || r.Method == http.MethodPost {
var updated Policy
if err := json.NewDecoder(r.Body).Decode(&updated); err != nil {
http.Error(w, "invalid policy json", http.StatusBadRequest)
return
}
mu.Lock()
policy = updated
data, err := json.MarshalIndent(policy, "", "  ")
if err == nil {
_ = os.WriteFile("policy.json", data, 0644)
policyHash = computeHash(data)
}
mu.Unlock()
w.Header().Set("Content-Type", "application/json")
_ = json.NewEncoder(w).Encode(policy)
return
}
http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

func handleHealth(w http.ResponseWriter, r *http.Request) {
w.Header().Set("Content-Type", "application/json")
_, _ = w.Write([]byte(`{"status":"ok","service":"nope"}`))
}

func main() {
loadPolicy()

mux := http.NewServeMux()
mux.HandleFunc("/health", handleHealth)
mux.HandleFunc("/api/policy", handlePolicy)
mux.HandleFunc("/api/audit", handleAudit)
mux.HandleFunc("/api/audit-batch", handleAuditBatch)
mux.HandleFunc("/api/scan", handleScan)
mux.HandleFunc("/api/events", handleEvents)
mux.HandleFunc("/api/events/clear", handleClearEvents)
mux.HandleFunc("/api/schemas", handleSchemas)
mux.HandleFunc("/api/stats", handleStats)

subFS, err := fs.Sub(embeddedStatic, "static")
if err != nil {
log.Fatal(err)
}
mux.Handle("/", http.FileServer(http.FS(subFS)))

port := os.Getenv("PORT")
if port == "" {
port = "8080"
}
log.Printf("NOPE listening on http://localhost:%s", port)
if err := http.ListenAndServe("0.0.0.0:"+port, mux); err != nil {
log.Fatal(err)
}
}