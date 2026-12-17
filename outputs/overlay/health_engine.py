"""Pure helpers for health thresholds, metric states, and hysteresis."""

STATE_RANK = {'healthy': 0, 'degraded': 1, 'down': 2, 'unknown': 3}


def classify_sample(metric_type, bad_direction, warning, critical, value_num=None,
                    value_text=None, applicable=True):
    if not applicable:
        return 'not_applicable'
    if metric_type == 'state':
        value = (value_text or '').strip().lower()
        if value == 'not_applicable':
            return 'not_applicable'
        if value in ('up', 'healthy', 'running', 'ok', 'success'):
            return 'healthy'
        if value in ('degraded', 'warning'):
            return 'degraded'
        if value in ('down', 'failed', 'stopped', 'error'):
            return 'down'
        return 'unknown'
    if value_num is None:
        return 'unknown'
    if bad_direction == 'low':
        if critical is not None and value_num <= critical:
            return 'down'
        if warning is not None and value_num <= warning:
            return 'degraded'
    else:
        if critical is not None and value_num >= critical:
            return 'down'
        if warning is not None and value_num >= warning:
            return 'degraded'
    return 'healthy'


def advance_state(current, candidate, candidate_state=None, candidate_n=0,
                  recovery_n=0):
    """Return next hysteresis state and counters after one classified sample."""
    if candidate == 'not_applicable':
        return 'not_applicable', None, 0, 0, current != 'not_applicable'
    if candidate == 'unknown':
        return 'unknown', None, 0, 0, current != 'unknown'
    if current == 'not_applicable':
        current = 'unknown'
    if current == 'unknown':
        if candidate == 'healthy':
            return candidate, None, 0, 0, True
        n = candidate_n + 1 if candidate_state == candidate else 1
        if n >= 3:
            return candidate, None, 0, 0, True
        return current, candidate, n, 0, False

    current_rank = STATE_RANK[current]
    candidate_rank = STATE_RANK[candidate]
    if candidate_rank > current_rank:
        n = candidate_n + 1 if candidate_state == candidate else 1
        if n >= 3:
            return candidate, None, 0, 0, True
        return current, candidate, n, 0, False
    if candidate_rank < current_rank:
        n = recovery_n + 1
        if n >= 5:
            return candidate, None, 0, 0, True
        return current, None, 0, n, False
    return current, None, 0, 0, False
