from .base import BaseRule, _call_name, _has_keyword_argument
from . import rules as _rules
from . import code_injection as _code_injection
from . import sql_injection as _sql_injection
from . import hardcoded_secrets as _hardcoded_secrets
from . import crypto as _crypto
from . import network as _network
from . import filesystem as _filesystem
from . import deserialization as _deserialization
from . import auth as _auth
from . import web as _web
from . import dangerous_functions as _dangerous_functions
from . import config as _config
from . import logging_errors as _logging_errors
from . import resource_management as _resource_management
from . import python_specific as _python_specific

_all_modules = (
    _rules,
    _code_injection,
    _sql_injection,
    _hardcoded_secrets,
    _crypto,
    _network,
    _filesystem,
    _deserialization,
    _auth,
    _web,
    _dangerous_functions,
    _config,
    _logging_errors,
    _resource_management,
    _python_specific,
)

_rule_names = sorted(
    name
    for module in _all_modules
    for name, value in vars(module).items()
    if (
        isinstance(value, type)
        and issubclass(value, BaseRule)
        and value is not BaseRule
        and value.__module__ == module.__name__
    )
)

globals().update({name: getattr(_rules, name) for name in _rule_names if hasattr(_rules, name)})
globals().update({name: getattr(_code_injection, name) for name in _rule_names if hasattr(_code_injection, name)})
globals().update({name: getattr(_sql_injection, name) for name in _rule_names if hasattr(_sql_injection, name)})
globals().update({name: getattr(_hardcoded_secrets, name) for name in _rule_names if hasattr(_hardcoded_secrets, name)})
globals().update({name: getattr(_crypto, name) for name in _rule_names if hasattr(_crypto, name)})
globals().update({name: getattr(_network, name) for name in _rule_names if hasattr(_network, name)})
globals().update({name: getattr(_filesystem, name) for name in _rule_names if hasattr(_filesystem, name)})
globals().update({name: getattr(_deserialization, name) for name in _rule_names if hasattr(_deserialization, name)})
globals().update({name: getattr(_auth, name) for name in _rule_names if hasattr(_auth, name)})
globals().update({name: getattr(_web, name) for name in _rule_names if hasattr(_web, name)})
globals().update({name: getattr(_dangerous_functions, name) for name in _rule_names if hasattr(_dangerous_functions, name)})
globals().update({name: getattr(_config, name) for name in _rule_names if hasattr(_config, name)})
globals().update({name: getattr(_logging_errors, name) for name in _rule_names if hasattr(_logging_errors, name)})
globals().update({name: getattr(_resource_management, name) for name in _rule_names if hasattr(_resource_management, name)})
globals().update({name: getattr(_python_specific, name) for name in _rule_names if hasattr(_python_specific, name)})

__all__ = [
    *_rule_names
]

del _rule_names, _rules
del _code_injection, _sql_injection, _hardcoded_secrets, _crypto
del _network, _filesystem, _deserialization, _auth
del _web, _dangerous_functions, _config, _logging_errors
del _resource_management, _python_specific