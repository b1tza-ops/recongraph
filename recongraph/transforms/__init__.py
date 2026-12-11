"""Importing this package registers every transform. To add one, create a module here,
decorate a function with @transform(name, input_type, description), and import it below."""
from . import (active, domain, extra, github, ip, keyed, lookalike, more, security, sources,  # noqa: F401
               threatintel, web, whois)
