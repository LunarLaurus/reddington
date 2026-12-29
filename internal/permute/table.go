package permute

// A rewrite is one way to say C differently. It has one row in the table below and up to two forms.
//
// The text form lists every place in a file where it applies. It reads lines, so it takes any C file, and it is guarded: what
// it makes means the same. permute and the solve kinds of a ROM project use the text forms, because such a project's candidate
// may be judged by less than all its bytes.
//
// The tree form works on the syntax tree of a file that holds one function, reaches into expressions and statements, and need
// not keep the meaning: the gate of an x86 project compares every byte of the function with every address resolved, so what is
// equal means what the target means. Each choice it makes, it asks of a chooser. Search answers by chance and goes on from
// what came nearer; Function answers in order, through every choice there is.
type rewrite struct {
	name   string
	text   func(lines []string) []edit
	tree   func(c *change) bool
	weight int  // how often Search tries it; it came from what solved functions of the Visual C++ passes
	long   bool // it makes many changes at once, so there is no end to its choices, and Function leaves it out
}

// table holds every rewrite once. Adding one changes what a seed of Search finds, and the order is the order of Function's
// candidates; the kinds of a ROM project name their rewrites themselves (kinds.go).
var table = []rewrite{
	{name: "reorder-decls", text: reorderDecls, tree: swapDeclarations, weight: 2},
	{name: "swap-commutative", text: swapCommutative, tree: swapOperands, weight: 1},
	{name: "inc-form", text: incForm, tree: stepForm, weight: 1},
	{name: "mirror-cmp", text: mirrorCmp, tree: mirrorComparison, weight: 2},
	{name: "swap-stmts", text: swapStmts, tree: swapStatements, weight: 6},
	{name: "compound", text: compound, tree: compoundForm, weight: 1},
	{name: "hoist-temp", text: hoistTemp, tree: hoistFirstValue, weight: 1},
	{name: "explicit-cast", text: explicitCast, tree: changeCast, weight: 2},
	{name: "index-to-pointer", text: indexToPointer, tree: indexForm, weight: 1},
	// The next five say what no compiler tells apart in one function, or change more than the function.
	{name: "reorder-const", text: reorderConst},
	{name: "literal-base", text: literalBase},
	{name: "loop-increment", text: loopIncrement},
	{name: "arrow-to-dot", text: arrowToDot},
	{name: "swap-params", text: swapParams},
	{name: "while-to-for", text: whileToFor}, // change-loop makes it, among the others

	{name: "merge-copy", tree: mergeCopy, weight: 5},
	{name: "merge-copies", tree: mergeCopies, weight: 1, long: true},
	{name: "inline-value", tree: inlineValue, weight: 6},
	{name: "reread-value", tree: rereadValue, weight: 3},
	{name: "read-after-step", tree: readAfterStep, weight: 2},
	{name: "own-pointer", tree: ownPointer, weight: 2},
	{name: "in-field", tree: inField, weight: 1},
	{name: "split-mask", tree: splitMask, weight: 2},
	{name: "take-memory", tree: takeHabit, weight: 1},
	{name: "split-variable", tree: splitVariable, weight: 2},
	{name: "name-value", tree: nameValue, weight: 5},
	{name: "copy-tail", tree: copyTail, weight: 4},
	{name: "goto-to-if", tree: gotoToIf, weight: 5},
	{name: "arms-to-ternary", tree: armsToTernary, weight: 4},
	{name: "join-conditions", tree: joinConditions, weight: 3},
	{name: "split-condition", tree: splitCondition, weight: 2},
	{name: "flip-if", tree: flipIf, weight: 3},
	{name: "flip-conditional", tree: flipConditional, weight: 1},
	{name: "arm-return", tree: armReturn, weight: 2},
	{name: "tail-out", tree: tailOut, weight: 2},
	{name: "unwrap-else", tree: unwrapElse, weight: 2},
	{name: "share-tail", tree: shareTail, weight: 2},
	{name: "change-type", tree: changeType, weight: 6},
	{name: "param-width", tree: paramWidth, weight: 3},
	{name: "return-directly", tree: returnDirectly, weight: 2},
	{name: "return-shared", tree: returnShared, weight: 1},
	{name: "return-truth", tree: returnTruth, weight: 1},
	{name: "change-loop", tree: changeLoop, weight: 5},
	{name: "count-down", tree: countDown, weight: 3},
	{name: "loop-step", tree: loopStep, weight: 3},
	{name: "regroup", tree: regroup, weight: 1},
	{name: "shift-form", tree: shiftForm, weight: 1},
	{name: "test-stored", tree: testStored, weight: 1},
	{name: "conditional-value", tree: conditionalValue, weight: 3},
	{name: "join-store", tree: joinStore, weight: 2},
	{name: "value-condition", tree: valueCondition, weight: 2},
	{name: "copy-structure", tree: copyStructure, weight: 1},
	{name: "use-constant", tree: useConstant, weight: 1},
	{name: "drop-statement", tree: dropStatement, weight: 1},
	{name: "bit-fields", tree: bitFields, weight: 3},
	{name: "flag-word", tree: flagWord, weight: 1},
	{name: "gather-locals", tree: gatherLocals, weight: 2},
	{name: "scope-block", tree: scopeBlock, weight: 2},
	{name: "pair-local", tree: pairLocal, weight: 1},
	{name: "empty-branch", tree: emptyBranch, weight: 2},
	{name: "step-inside", tree: stepInside, weight: 3},
	{name: "assign-inside", tree: assignInside, weight: 3},
	{name: "fold-tail", tree: foldTail, weight: 2},
	{name: "goto-to-else", tree: gotoToElse, weight: 3},
	{name: "join-tail", tree: sharedTail, weight: 3},
	{name: "jumps-to-blocks", tree: jumpsToBlocks, weight: 4},
	{name: "goto-to-break", tree: gotoToBreak, weight: 3},
	{name: "if-to-goto", tree: ifToGoto, weight: 3},
	{name: "cross-jump", tree: crossJump, weight: 3},
	{name: "argument-type", tree: argumentType, weight: 2},
	{name: "pass-pair", tree: passPair, weight: 2},
	{name: "while-break", tree: whileBreak, weight: 5},
	{name: "offset-to-index", tree: offsetToIndex, weight: 4},
	{name: "unused-local", tree: unusedLocal, weight: 3},
	{name: "callee-convention", tree: calleeConvention, weight: 3},
	{name: "wide-argument", tree: wideArgument, weight: 1},
	{name: "own-parameter", tree: ownParameter, weight: 1},
	{name: "return-value", tree: returnValue, weight: 1},
	{name: "choose-value", tree: chooseValue, weight: 1},
	{name: "return-object", tree: returnObject, weight: 3},
	{name: "test-copy", tree: testCopy, weight: 1},
	{name: "read-stored", tree: readStored, weight: 2},
	{name: "step-parameter", tree: stepParameter, weight: 1},
	{name: "before-condition", tree: beforeCondition, weight: 2},
	{name: "one-structure", tree: oneStructure, weight: 1},
	{name: "walk-list", tree: walkList, weight: 1},
	{name: "step-walk", tree: stepWalk, weight: 1},
	{name: "move-case", tree: moveCase, weight: 2},
	{name: "fill-loop", tree: fillLoop, weight: 1},
	{name: "copy-parameter", tree: copyParameter, weight: 1},
	{name: "copy-before-loop", tree: copyBeforeLoop, weight: 1},
	{name: "move-declaration", tree: moveDeclaration, weight: 3},
	{name: "declared-type", tree: declaredType, weight: 2},
	{name: "move-global", tree: moveGlobal, weight: 3},
	{name: "struct-tail", tree: structTail, weight: 2},
	{name: "sink-case-tail", tree: sinkCaseTail, weight: 2},
	{name: "lift-case-tail", tree: liftCaseTail, weight: 1},
	{name: "case-exit", tree: caseExit, weight: 1},
	{name: "guard-loop", tree: guardLoop, weight: 2},
}

var totalWeight = func() int {
	n := 0
	for _, w := range table {
		n += w.weight
	}
	return n
}()

// named picks rewrites with a text form, in the order asked for.
func named(names ...string) []rewrite {
	out := make([]rewrite, 0, len(names))
	for _, n := range names {
		for _, w := range table {
			if w.name == n && w.text != nil {
				out = append(out, w)
			}
		}
	}
	if len(out) != len(names) {
		panic("permute: a kind names a rewrite that has no text form")
	}
	return out
}

// TextRewrites and TreeRewrites name the rewrites that have each form, for the documentation and its test.
func TextRewrites() []string { return names(func(w rewrite) bool { return w.text != nil }) }

// TreeRewrites names the rewrites that work on the syntax tree of one function.
func TreeRewrites() []string { return names(func(w rewrite) bool { return w.tree != nil }) }

func names(keep func(rewrite) bool) []string {
	var out []string
	for _, w := range table {
		if keep(w) {
			out = append(out, w.name)
		}
	}
	return out
}
