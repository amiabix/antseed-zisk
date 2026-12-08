// Folds two Moonshot job ranges A = [s, m) and B = [m, e) into [s, e).
// Slots: 0 start, 1 end, 2-9 prev accumulator, 10-17 next accumulator,
// 18 answer count, 19-26 notary key hash, 27 misses against the audit answer key, 28 questions scored.
template AggregatePublics(nPublicsAgg) {
    signal output aggregated_publics[nPublicsAgg];
    signal input a_publics[ZISK_PUBLICS()];
    signal input b_publics[ZISK_PUBLICS()];

    a_publics[1] === b_publics[0];
    for (var i = 0; i < 8; i++) {
        a_publics[10 + i] === b_publics[2 + i];
        a_publics[19 + i] === b_publics[19 + i];
    }

    aggregated_publics[0] <== a_publics[0];
    aggregated_publics[1] <== b_publics[1];
    for (var i = 0; i < 8; i++) {
        aggregated_publics[2 + i] <== a_publics[2 + i];
        aggregated_publics[10 + i] <== b_publics[10 + i];
        aggregated_publics[19 + i] <== a_publics[19 + i];
    }
    aggregated_publics[18] <== a_publics[18] + b_publics[18];
    aggregated_publics[27] <== a_publics[27] + b_publics[27];
    aggregated_publics[28] <== a_publics[28] + b_publics[28];

    for (var i = 0; i < ZISK_PUBLICS(); i++) {
        _ <== a_publics[i];
        _ <== b_publics[i];
    }
}
