"""Detection services package.

This package uses lazy imports to avoid circular dependencies between
ml_detection, rule_detection, and their dependencies.
"""

# These are lazy-loaded on first access to avoid circular imports
_ml_detection_module = None
_rule_detection_module = None


def _get_ml_detection():
    global _ml_detection_module
    if _ml_detection_module is None:
        from app.services.detection import ml_detection
        _ml_detection_module = ml_detection
    return _ml_detection_module


def _get_rule_detection():
    global _rule_detection_module
    if _rule_detection_module is None:
        from app.services.detection import rule_detection
        _rule_detection_module = rule_detection
    return _rule_detection_module


def detector_status():
    return _get_ml_detection().detector_status()


def run_ml_detection(investigation_id: str, db, force_rescore: bool = False):
    return _get_ml_detection().run_ml_detection(investigation_id, db, force_rescore)


def run_rule_detection(investigation_id: str, db, force_rescore: bool = False):
    return _get_rule_detection().run_rule_detection(investigation_id, db, force_rescore)


def get_rule_alerts(investigation_id: str, db):
    return _get_rule_detection().get_rule_alerts(investigation_id, db)


def run_all_detection(investigation_id: str, db, force_rescore: bool = False):
    return _get_rule_detection().run_all_detection(investigation_id, db, force_rescore)


def detect_ssh_brute_force(events):
    return _get_rule_detection().detect_ssh_brute_force(events)


def detect_success_after_failures(events):
    return _get_rule_detection().detect_success_after_failures(events)


def detect_multi_account_targeting(events):
    return _get_rule_detection().detect_multi_account_targeting(events)


def detect_suspicious_web_paths(events):
    return _get_rule_detection().detect_suspicious_web_paths(events)


def detect_unusual_auth_patterns(events):
    return _get_rule_detection().detect_unusual_auth_patterns(events)


def detect_cross_server_activity(events):
    return _get_rule_detection().detect_cross_server_activity(events)


def detect_auth_web_combinations(events):
    return _get_rule_detection().detect_auth_web_combinations(events)


__all__ = [
    "detector_status",
    "run_ml_detection",
    "run_rule_detection",
    "get_rule_alerts",
    "run_all_detection",
    "detect_ssh_brute_force",
    "detect_success_after_failures",
    "detect_multi_account_targeting",
    "detect_suspicious_web_paths",
    "detect_unusual_auth_patterns",
    "detect_cross_server_activity",
    "detect_auth_web_combinations",
]
