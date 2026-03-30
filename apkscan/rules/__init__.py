import importlib
import pkgutil
from typing import List, Type
from apkscan.rules.base import Rule


def discover_rules() -> List[Type[Rule]]:
    """Импортировать все модули в пакете rules/ и вернуть все подклассы Rule."""
    # Note: we need to use a more robust way to find the package path
    package_name = "apkscan.rules"
    try:
        package = importlib.import_module(package_name)
    except ImportError:
        return []

    result = []
    for importer, modname, ispkg in pkgutil.iter_modules(package.__path__):
        if modname == "base":
            continue
        
        module = importlib.import_module(f"{package_name}.{modname}")
        for attr_name in dir(module):
            attr = getattr(module, attr_name)
            if (
                isinstance(attr, type)
                and issubclass(attr, Rule)
                and attr is not Rule
            ):
                result.append(attr)
    return result
