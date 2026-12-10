"""Phase 2 STUDENT STARTER: simplified, Bombe-inspired Enigma cryptanalysis.

Uses the historical Enigma I rotor wirings and Phase 1's *simplified* model:
all rings fixed at A, three rotors I/II/III, Reflector B, correct double-stepping.

Important historical distinction: this is a SOFTWARE TEACHING MODEL, not an
accurate electrical/emulation model of a Turing-Welchman Bombe. In particular
its full-stepping rotor core and partial plugboard propagation are pedagogical
choices. A returned stop is a HYPOTHESIS, not a proven complete Enigma key.

Complete TODOs 1-7. This depends on your COMPLETED Phase 1 starter module.

Run public tests:
    python -m unittest -v test_bombe_public_simplified.py

Examples in docstrings describe expected results and may fail until TODOs
have been completed. Python 3.10+; standard library only.
"""
from __future__ import annotations

from collections import Counter
from itertools import permutations, product

from enigma_starter_simplified import (
    ALPHABET, ROTOR_SPECS, REFLECTOR_B,
    Rotor, Reflector, make_machine,
)


def normalize(text: str) -> str:
    """Uppercase and keep ASCII A-Z only.

    >>> normalize('Weather report: 06:30!')
    'WEATHERREPORT'
    """
    if not isinstance(text, str):
        raise ValueError('Expected text')
    return ''.join(c for c in text.upper() if c in ALPHABET)


def crib_alignments(ciphertext: str, crib: str) -> list[int]:
    """Return zero-based crib offsets without a same-letter collision.

    >>> crib_alignments('QAXD', 'AB')
    [0, 2]
    >>> crib_alignments('AXYZ', 'A')
    [1, 2, 3]
    """
    # TODO 1: Slide the crib over the ciphertext. Discard every offset
    # with any plaintext/ciphertext letter collision (Enigma never
    # enciphers a letter to itself). Return sorted zero-based offsets.
    norm_cipher = normalize(ciphertext)
    norm_crib = normalize(crib)
    if not norm_crib:
        raise ValueError('Crib must contain letters')
    if len(norm_crib) > len(norm_cipher):
        return []

    valid_offsets = []
    for offset in range(len(norm_cipher)-len(norm_crib) + 1):
        segment = norm_cipher[offset:offset + len(norm_crib)]
        is_valid = True
        for i in range(len(norm_crib)):
            p = norm_crib[i]
            c = segment[i]
            if p == c:
                is_valid = False
                break
        if is_valid:
            valid_offsets.append(offset)
    return valid_offsets 


class CribMenu:
    """A crib aligned against intercepted ciphertext, stored as letter edges.

    Each edge is (absolute_message_index, plaintext_letter, ciphertext_letter).
    The graph links plaintext and ciphertext letters, but edge labels preserve
    message position because each position has a DIFFERENT rotor permutation.

    >>> m = CribMenu('QAZB', 'HI', 1)
    >>> m.edges
    ((1, 'H', 'A'), (2, 'I', 'Z'))
    """
    def __init__(self, ciphertext: str, crib: str, offset: int):
        self._ciphertext = normalize(ciphertext)
        self._crib = normalize(crib)
        if not self._crib:
            raise ValueError('Crib must contain letters')
        if not isinstance(offset, int) or offset not in crib_alignments(self._ciphertext, self._crib):
            raise ValueError('Offset out of bounds or self-encryption collision')
        self._offset = offset
        self._edges = tuple((offset+j, p, c)
                            for j, (p, c) in enumerate(zip(self._crib, self._ciphertext[offset:offset+len(self._crib)])))

    @property
    def offset(self) -> int:
        return self._offset

    @property
    def edges(self) -> tuple[tuple[int, str, str], ...]:
        return self._edges

    @property
    def crib(self) -> str:
        return self._crib

    def degrees(self) -> dict[str, int]:
        """Count incident edges; a repeated letter may make a useful test letter."""
        # TODO 2: Return the incident edge count for each letter.
        counts: Counter[str] = Counter()
        for i, p, c, in self._edges:
            counts[p] += 1
            counts[c] += 1
        return dict(sorted(counts.items()))
    
    def suggested_test_letter(self) -> str:
        """Choose a frequently occurring letter in the menu (ties alphabetical)."""
        # TODO 2: Prefer the highest-degree letter; alphabetically on ties.
        deg = self.degrees()
        if not deg:
            raise ValueError ("Menu has no edges")
        return min(deg.keys(), key=lambda ch:(-deg[ch], ch))


def _core_tables(order: tuple[str, str, str], positions: str, last_index: int) -> list[tuple[int, ...]]:
    """Compute electrical core permutation for *every* absolute message index.

    No plugboard. Rotor stepping occurs once BEFORE each table is sampled.
    It reuses Phase 1's public Rotor interface, not private machine fields.
    """
    # TODO 4: Construct three Phase 1 Rotor objects and a Reflector.
    # For i in range(last_index + 1):
    #   * check notch states BEFORE movement
    #   * advance the necessary rotors
    #   * for every contact x=0..25, calculate rotor-only transformation
    #     R_i(x) using forward rotor trip, reflector, backward rotor trip
    # Return a list of length last_index+1, each a tuple of 26 indices.
    if len(order) != 3 or len(set(order)) != 3:
        raise ValueError('Rotor order must contain 3 distinct rotors')
    norm_pos = normalize(positions)
    if len(norm_pos) != 3:
        raise ValueError("Letter must be 3")
    if last_index < 0:
        raise ValueError("last digit must be positive")

    left = Rotor(order[0], *ROTOR_SPECS[order[0]], position=norm_pos[0])
    middle = Rotor(order[1], *ROTOR_SPECS[order[1]], position=norm_pos[1])
    right = Rotor(order[2], *ROTOR_SPECS[order[2]], position=norm_pos[2])
    reflector = Reflector(REFLECTOR_B)

    tables = []
    for i in range(last_index + 1):
        mid_at_notch = middle.at_notch
        right_at_notch = right.at_notch
        if mid_at_notch:
            left.advance()
            middle.advance()
        elif right_at_notch:
            middle.advance()
        right.advance()

        table = []
        for i in range(26):
            sig = right.forward(i)
            sig = middle.forward(sig)
            sig = left.forward(sig)
            sig = reflector.reflect(sig)
            sig = left.backward(sig)
            sig = middle.backward(sig)
            sig = right.backward(sig)
            table.append(sig)
        tables.append(tuple(table))

    return tables

def _assign(mapping: dict[str, str], a: str, b: str) -> bool:
    """Try to extend an involution with a <-> b; raise on contradiction."""
    if mapping.get(a, b) != b or mapping.get(b, a) != a:
        raise ValueError('Contradictory plugboard assignment')
    changed = (a not in mapping or b not in mapping)
    mapping[a] = b
    mapping[b] = a
    return changed


def _pair_count(mapping: dict[str, str]) -> int:
    return sum(a < b for a, b in mapping.items())


class BombeSimulator:
    """Search rotor settings and propagate crib-derived plugboard constraints.

    Core search is exhaustive only when the plugboard is disabled. The
    Bombe-inspired method tests ONE guessed plugboard partner for a letter in
    the menu and propagates deductions; it does NOT search every still-unknown
    plugboard connection. Therefore 'stops' are *partial* hypotheses.
    """
    def __init__(self, ciphertext: str, crib: str):
        self._ciphertext = normalize(ciphertext)
        self._crib = normalize(crib)
        if not self._crib:
            raise ValueError('Crib must contain at least one letter')

    @property
    def ciphertext(self) -> str:
        return self._ciphertext

    @property
    def crib(self) -> str:
        return self._crib

    def alignments(self) -> list[int]:
        return crib_alignments(self._ciphertext, self._crib)

    def menu(self, offset: int) -> CribMenu:
        return CribMenu(self._ciphertext, self._crib, offset)

    def search_no_plugboard(self, orders=None, offsets=None, positions=None) -> list[tuple[tuple[str, str, str], str, int]]:
        """Exhaustive exact search for a DISABLED plugboard.

        Returns ALL matches as (order, initial windows, crib offset), sorted
        in order of exploration. Candidates can be nonunique for short cribs.

        >>> c = make_machine(positions='ABC').process_text('HELLOWORLD')
        >>> ('I', 'II', 'III'), 'ABC', 0  # doctest: +SKIP
        """
        # TODO 3: Exhaustively try each allowed rotor order, three-letter
        # starting windows, and valid crib offset using make_machine(...).
        # Decrypt from index 0, since stepping before the crib still matters.
        # Return ALL matches as (order_tuple, windows, offset), in exploration
        # order, not just the first match.
        valid_offsets = self.alignments()
        candidate_offset = []
        if offsets is None:
            for off in valid_offsets:
                candidate_offset.append(off) 
        else:
            for off in offsets:
                if off in valid_offsets:
                    candidate_offset.append(off)

        if len(candidate_offset) == 0:
            return []

        candidate_order = []
        if orders is None:
            rotor_names = list(ROTOR_SPECS.keys())
            for r1 in rotor_names:
                for r2 in rotor_names:
                    for r3 in rotor_names:
                        if r1 != r2 and r1 != r3 and r2 != r3:
                            candidate_order.append((r1,r2,r3))
        else:
            for o in orders:
                candidate_order.append(tuple(o))

        candidate_position = []
        if positions is None:
            for c1 in ALPHABET:
                for c2 in ALPHABET:
                    for c3 in ALPHABET:
                        candidate_position.append(c1 + c2 + c3)
        else:
            for p in positions:
                candidate_position.append(normalize(p))

        crib_len = len(self._crib)
        matches = []

        for order in candidate_order:
            for windows in candidate_position :
                for offset in candidate_offset:
                    machine = make_machine(order=order, positions=windows, pairs=())
                    text_to_decode = self._ciphertext[:offset + crib_len]
                    decoded_prefix = machine.process_text(text_to_decode)
                    decoded_crib_part = decoded_prefix[offset:]
                    if decoded_crib_part == self._crib:
                        matches.append((order, windows, offset))
        return matches

        

    def propagate(self, menu: CribMenu, order: tuple[str, str, str], positions: str,
                  test_letter: str, guessed_partner: str, max_pairs: int = 10) -> dict:
        """Propagate one hypothesis S(test_letter)=guessed_partner across menu edges.

        At index i, S(C_i) = R_i(S(P_i)). A deduced S(x)=y *also* requires
        S(y)=x (reciprocal plugboard). Return partial mapping and checked-edge
        counts; raise ValueError for contradiction or too many pairs.

        An unvisited edge remains UNCHECKED; a success is a *possible* stop,
        not proof that a complete plugboard consistent with the crib exists.
        """
        # TODO 5: Build rotor-only permutation tables with _core_tables.
        # Let S be the unknown reciprocal plugboard, R_i the rotor+reflector
        # core at absolute index i: S(C_i) = R_i(S(P_i)).
        # Begin with S(test_letter)=guessed_partner and its reciprocal.
        # Propagate until nothing new is learned. Contradictions must raise
        # ValueError. Reject > max_pairs nontrivial swaps.
        # Return partial mapping, pair list, fixed letters, and counts of
        # checked / unresolved menu edges (see instructor specification).
        t_letter = normalize(test_letter)
        g_partner = normalize(guessed_partner)
        if len(t_letter) != 1 or len(g_partner) != 1:
            raise ValueError('test_letter and guessed_partner must be single A-Z letters')
        last_index = max(idx for idx, _, _ in menu.edges)
        tables = _core_tables(order, positions, last_index)

        mapping = {}
        _assign(mapping, t_letter, g_partner)
        if _pair_count(mapping) > max_pairs:
            raise ValueError('Exceeded max_pairs')

        change = True
        while change:
            change = False
            for idx, p_let, c_let in menu.edges:
                table = tables[idx]
                if p_let in mapping:
                    s_p = ord(mapping[p_let]) - 65
                    s_c = chr(table[s_p] + 65)
                    if _assign(mapping, c_let, s_c):
                        change = True
                if c_let in mapping:
                    s_c = ord(mapping[c_let]) - 65
                    s_p = chr(table[s_c] + 65)
                    if _assign(mapping, p_let, s_p):
                        change = True
                if _pair_count(mapping) > max_pairs:
                    raise ValueError('Exceeded max_pairs')

        checked_edge = 0    
        for idx, p_let, c_let in menu.edges:
            if p_let in mapping and c_let in mapping:
                table = tables[idx]
                s_p = ord(mapping[p_let]) - 65
                expected_c = chr(table[s_p] + 65)
                if mapping[c_let] != expected_c:
                    raise ValueError('Contradictory edge constraint')
                checked_edge += 1

        pairs = tuple(sorted(f'{a}{b}' for a, b in mapping.items() if a < b))
        fixed = tuple(sorted(a for a, b in mapping.items() if a == b))
        return {
            'order': tuple(order),
            'positions': normalize(positions),
            'test_letter': t_letter,
            'guessed_partner': g_partner,
            'mapping': dict(sorted(mapping.items())),
            'pairs': pairs,
            'fixed': fixed,
            'checked_edges': checked_edge,
            'unresolved_edges': len(menu.edges) - checked_edge,
        }
    
    def run_menu(self, menu: CribMenu, order: tuple[str, str, str],
                 positions_to_try, test_letter: str | None = None,
                 partners: str = ALPHABET, max_pairs: int = 10) -> list[dict]:
        """Generate partial Bombe-inspired stops for the supplied rotor candidates.

        Recommended initial exercise: supply 2-5 possible initial windows, NOT
        all 17,576. The optional partner list enables a classroom hypothesis.
        """
        # TODO 6: For each candidate starting window and each hypothesized
        # partner, call propagate(). Discard contradictions and report all
        # surviving partial hypotheses. Never claim they are complete keys.
        chosen_test = menu.suggested_test_letter() if test_letter is None else normalize(test_letter)
        norm_partners = normalize(partners)
        stops: list[dict] = []

        for windows in positions_to_try:
            for partner in norm_partners:
                try:
                    stop = self.propagate(
                        menu=menu,
                        order=order,
                        positions=windows,
                        test_letter=chosen_test,
                        guessed_partner=partner,
                        max_pairs=max_pairs,
                    )
                    stops.append(stop)
                except ValueError:
                    continue

        return stops


class CandidateChecker:
    """Verify FULL candidate configurations using the completed Phase 1 Enigma.

    A Bombe stop usually has only PARTIAL plugboard wiring; this checker
    requires a full hypothesized set of pairs before a conclusive crib test.
    """
    def __init__(self, ciphertext: str, crib: str, offset: int):
        self.menu = CribMenu(ciphertext, crib, offset)
        self._ciphertext = normalize(ciphertext)

    def check(self, order: tuple[str, str, str], positions: str, pairs=()) -> dict:
        # TODO 7: Build a fresh completed Phase 1 machine with ALL proposed
        # plugboard pairs, decrypt the ciphertext, and check its crib slice.
        # Return a dict matching the documented instructor interface.
        norm_pair = tuple(pairs)
        machine = make_machine(order=order, positions=positions, pairs=norm_pair)
        plain_txt = machine.process_text(self._ciphertext)
        offset = self.menu.offset
        crib = self.menu.crib
        matches_crib = (plain_txt[offset:offset + len(crib)] == crib)
        return {
            'order': tuple(order),
            'positions': normalize(positions),
            'offset': offset,
            'pairs': norm_pair,
            'matches_crib': matches_crib,
            'plaintext': plain_txt,
        }


def main():
    """Run the classroom exercise after completing the TODO methods."""
    ciphertext = 'CLLRHUOGSYSDBJNMEBPBEVSGHYBSB'
    attack = BombeSimulator(ciphertext, 'WETTERVORHERSAGE')
    print('Phase 2 classroom intercept (synthetic data)')
    print('Ciphertext:', ciphertext)
    print('Plausible alignments:', attack.alignments())
    print('Use search_no_plugboard to recover all matching rotor positions.')


if __name__ == '__main__':
    main()
