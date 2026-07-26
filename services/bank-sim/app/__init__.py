"""External bank simulator -- deliberately outside the company trust boundary.

This process stands in for the receiving bank. What it does *not* have is the
point of it:

  * no CKKS key of any kind, public, evaluation or secret;
  * no payroll approval role -- ``bank_admin`` exists only here and is never a
    valid role for the payroll API (build contract, section 1);
  * no access to the payroll or bank databases, and no shared code with the
    company services, because a real bank would share neither.

It therefore sees exactly what a bank sees: a credit file of masked accounts
and net amounts, and nothing about how those amounts were arrived at.
"""
