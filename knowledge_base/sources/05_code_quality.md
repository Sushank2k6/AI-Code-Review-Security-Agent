# Code smells and complexity
Long functions, deep nesting, duplicated logic and high cyclomatic complexity make code hard to test. Extract small functions, use guard clauses, give one responsibility per class.

# Exception handling
Do not use empty or bare except blocks. Catch specific exceptions, log without secrets, and fail closed.
