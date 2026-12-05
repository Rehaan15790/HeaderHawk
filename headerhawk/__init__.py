__version__ = "0.6.0"
__all__ = ["scan", "__version__"]


def __getattr__(name):
    if name == "scan":
        from .scanner import scan

        return scan
    raise AttributeError(f"module 'headerhawk' has no attribute {name!r}")
