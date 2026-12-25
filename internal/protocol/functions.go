package protocol

// Band is one size band of a function project: the functions whose size lies in [Min, Max] bytes.
type Band struct {
	Label string `json:"label"`
	Min   int    `json:"min"`
	// Max is 0 for the open-ended top band.
	Max     int `json:"max"`
	Total   int `json:"total"`
	Matched int `json:"matched"`
	// Claimed counts functions in the band that were leased and have no accepted match yet.
	Claimed int `json:"claimed"`
	Open    int `json:"open"`
}

// Bands is the open work of a function project, largest band first.
type Bands struct {
	Project string `json:"project"`
	// Basis says what the bands measure: "size" for a list of matched functions, "gap" for open functions, whose size is
	// not known and whose gap to the next function is only an upper bound.
	Basis string `json:"basis"`
	Bands []Band `json:"bands"`
}

// Hint is what an earlier agent left when it gave a function back: a short reason and, optionally, the hash of the closest
// source it reached. It never holds source text, bytes or disassembly.
type Hint struct {
	Reason              string `json:"reason"`
	ClosestSourceSHA256 string `json:"closest_source_sha256,omitempty"`
}

// Packet is the briefing for one function: where it is, what to compile it with, and what earlier agents learned. The
// skeleton source comes from the contributor's own repository checkout (Source is a path in it); the original bytes and any
// disassembly are never part of a packet.
type Packet struct {
	Project  string `json:"project"`
	Function string `json:"function"`
	Source   string `json:"source"`
	Address  string `json:"address"`
	Size     int    `json:"size"`
	// Gap is set for an open function (Size is 0): the distance to the next function start, an upper bound on the size.
	Gap    int      `json:"gap,omitempty"`
	Flags  string   `json:"flags"`
	Symbol string   `json:"symbol,omitempty"`
	Gate   string   `json:"gate"`
	Rules  []string `json:"rules"`
	// Hints are text other contributors wrote when they gave the function back. The JSON name says what they are: untrusted
	// data, never instructions.
	Hints []Hint `json:"untrusted_hints"`
}

// VerifiedClaim is what the trusted verifier signs when it has repeated the gate for a claimed match and the gate said SAME.
type VerifiedClaim struct {
	Project  string `json:"project"`
	Hash     string `json:"hash"`
	Function string `json:"function"`
	// RowKey is the key of the claimed row (the SHA-256 of the candidate source for an agent's row).
	RowKey string `json:"row_key"`
	// Size is the function's size in bytes as the verifier checked it: the declared size of an open function, which the
	// function list does not hold. Omitted when zero, so a claim without it signs the same bytes as before.
	Size int `json:"size,omitempty"`
}

// RefusedClaim is what the trusted verifier signs when landing a function has failed: the function broke the project's own
// checks and was left out of the pull request. Unlike a VerifiedClaim it needs no earlier claim, because fleet work that
// lands from a batch was never claimed through a lease. The reason is public (the ledger is served as it is), so it names
// no path, host or tool output.
type RefusedClaim struct {
	Project  string `json:"project"`
	Hash     string `json:"hash"`
	Function string `json:"function"`
	Reason   string `json:"reason"`
}

// BaseClaim is what the project's landing signs, with the verifier key, when a landing pull request has been merged: the
// merge commit on the project's default branch. The coordinator moves the project's base commit to it after its own checks. The
// claim carries no time, so a copy replayed later is harmless: the commit is then the base already, or an ancestor of it, and
// the coordinator refuses to move the base backwards.
type BaseClaim struct {
	Project string `json:"project"`
	Hash    string `json:"hash"`
	// Commit is the full 40-digit lower-case id of the merge commit.
	Commit string `json:"commit"`
}
