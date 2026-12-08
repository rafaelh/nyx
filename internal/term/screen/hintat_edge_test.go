package screen_test

import (
	"testing"

	"github.com/rafaelh/nyx/internal/term/screen"
)

func TestHintAt_AnEmptyKeyIsNeverClicked(t *testing.T) {
	t.Parallel()
	// "a/ X": the part after the trailing '/' has no key, so its description does nothing.
	hs := []screen.Hint{{Keys: "a/", Does: "X"}}
	checkHintAt(t, hs, 80,
		cols(0, 0, 0, "a"),
		none(1, 5),
	)
}

func TestHintAt_AnAmbiguousCharacterWithVariationSelectorIsTwoCellsInBothLayouts(t *testing.T) {
	t.Parallel()
	// "↔️ Swap  z Zap": "↔️" is two cells whether the terminal draws ambiguous characters one
	// cell wide or two, so the hint after it keeps its first cell.
	hs := []screen.Hint{{Keys: "↔️", Does: "Swap"}, {Keys: "z", Does: "Zap"}}
	checkHintAt(t, hs, 80,
		cols(0, 6, 0, "↔️"),
		none(7, 8),
		cols(9, 13, 1, "z"),
		none(14, 20),
	)
}
