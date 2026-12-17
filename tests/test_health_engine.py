import unittest

from health_engine import advance_state, classify_sample


class HealthEngineSyntheticFleetTests(unittest.TestCase):
    def test_watcher_service_states_are_normalized(self):
        self.assertEqual(classify_sample('state', 'state', None, None, value_text='Running'), 'healthy')
        self.assertEqual(classify_sample('state', 'state', None, None, value_text='Stopped'), 'down')

    def test_synthetic_fleet_keeps_missing_and_retired_entities_out_of_healthy(self):
        fleet = [
            {'expected': True, 'samples': []},  # Never reported.
            {'expected': False, 'samples': [], 'change': 'vanished'},
            {'expected': True, 'samples': ['up', 'down', 'down', 'down'] + ['up'] * 5},
            {'expected': True, 'samples': []},  # Explicitly has no data.
        ]
        fleet.extend({'expected': True, 'samples': ['up']} for _ in range(96))

        results = []
        for entity in fleet:
            current, candidate_state, candidate_n, recovery_n = 'unknown', None, 0, 0
            for value in entity['samples']:
                candidate = classify_sample('state', 'state', None, None, value_text=value)
                current, candidate_state, candidate_n, recovery_n, _ = advance_state(
                    current, candidate, candidate_state, candidate_n, recovery_n
                )
            results.append((entity['expected'], current))

        expected = [state for is_expected, state in results if is_expected]
        self.assertEqual(len(fleet), 100)
        self.assertEqual(expected.count('healthy'), 97)
        self.assertEqual(expected.count('unknown'), 2)
        self.assertNotEqual(results[0][1], 'healthy')
        self.assertNotEqual(results[3][1], 'healthy')
        self.assertEqual(results[1][0], False)
        self.assertEqual(results[2][1], 'healthy')
        self.assertEqual(expected.count('healthy') + expected.count('unknown'), len(expected))

    def test_unhealthy_transition_and_recovery_hysteresis(self):
        state = 'healthy'
        candidate_state = None
        candidate_n = recovery_n = 0

        for _ in range(2):
            state, candidate_state, candidate_n, recovery_n, changed = advance_state(
                state, 'down', candidate_state, candidate_n, recovery_n
            )
            self.assertFalse(changed)
            self.assertEqual(state, 'healthy')
        state, candidate_state, candidate_n, recovery_n, changed = advance_state(
            state, 'down', candidate_state, candidate_n, recovery_n
        )
        self.assertTrue(changed)
        self.assertEqual(state, 'down')

        for _ in range(4):
            state, candidate_state, candidate_n, recovery_n, changed = advance_state(
                state, 'healthy', candidate_state, candidate_n, recovery_n
            )
            self.assertFalse(changed)
            self.assertEqual(state, 'down')
        state, candidate_state, candidate_n, recovery_n, changed = advance_state(
            state, 'healthy', candidate_state, candidate_n, recovery_n
        )
        self.assertTrue(changed)
        self.assertEqual(state, 'healthy')


if __name__ == '__main__':
    unittest.main()
