# Spec 3 of 3: Clickable footer hints in the viewer

## Goal

In `nyx view` I can use the mouse to do what the footer hints offer, for example starting a note
from the `+ Note` hint, without needing to know the key. Done when clicking any footer hint does
what pressing its key does.

Depends on: none. When spec 1 is in place, its `+ Note` hint is clickable like any other.

## Behaviours

**B1.** Every footer hint in the viewer can be clicked, and clicking it does what its key does at
that moment.

**B2.** A hint cut off for lack of room can't be clicked, and its key still works.

## Out of scope

- Review decision not taken up: what clicking a hint for two opposite keys (such as `↑/↓ Move`)
  does, and whether its halves are clicked separately. This is left to design.
- Clickable hints outside `nyx view`, such as in `nyx setup`.
