"""Static scanner fixture only. The function is never called."""


def unsafe_expression(untrusted_expression):
    return eval(untrusted_expression)
