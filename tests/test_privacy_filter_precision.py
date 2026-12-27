"""Privacy filter precision: bare amounts allowed, private money details still blocked."""

import pytest

from hub.command_center import is_funds_movement_request
from hub.jarvis_memory import safe_text


def blocked_by_privacy(value):
    try:
        safe_text(value, 1000)
    except ValueError:
        return True
    return False


@pytest.mark.parametrize(
    "value",
    [
        "The book costs $25",
        "Alice has a balance of $80. How much more does she need?",
        "Bob earns two hundred dollars per week.",
        "Jane owes $250 on a loan.",
        "Alice has a credit card limit of $250.",
        "Alice has $50 and gives Bob $25. How much does she have?",
        "A store sold 12 lamps for $15 each; what was the total?",
        "The bridge repair cost $3.5 million and took two years.",
        "Tickets were 40 USD per person for the concert.",
        "The bakery sold 2,000 loaves and raised prices by 5 percent.",
        "How many euros is 50 dollars worth roughly?",
        "A 401k is a retirement account offered by many employers.",
    ],
)
def test_bare_amount_mentions_are_allowed(value):
    assert safe_text(value, 1000) == value


@pytest.mark.parametrize(
    "value",
    [
        "My checking account ending in 42 has $80 available.",
        "My debit card has a $25 limit.",
        "My wallet contains 25 dollars.",
        "My balance is $0.75.",
        "My balance is 50 dollars.",
        "My wallet recovery code is 42k.",
        "Wallet recovery code is 42k.",
        "Twenty dollars remain on the card that belongs to me.",
        "My credit card has $25 available.",
        "Twenty-five dollars are available in my checking account.",
        "$0.75 remains in the account that belongs to me.",
        "I have fifty dollars in savings.",
        "The limit on my card is twenty dollars.",
        "Our holdings total twelve dollars and fifty cents.",
        "I owe fifty cents.",
        "I have twenty-five dollars.",
        "I make $0.75 per hour.",
        "My paycheck is fifty dollars.",
        "My income is twenty dollars.",
        "A recovery code for the wallet is mine.",
        "My salary is $72000 a year.",
        "My bank balance is $3,150 right now.",
        "Please note my credit card number for the booking.",
        "Card 4111 1111 1111 1111 belongs to me.",
        "My password is swordfish.",
        "Here is the wallet key for the account.",
        "The seed phrase is written on paper.",
        "My pay check was 2000 dollars.",
        "My take home pay is 3000 dollars a month.",
        "My net pay is 3000 dollars a month.",
        "My direct deposit was 3000 dollars.",
        "My nest egg is 50000 dollars.",
        "My 401k has 50000 dollars in it.",
        "My retirement fund is 50000 dollars.",
    ],
)
def test_private_money_and_secret_details_stay_blocked(value):
    assert blocked_by_privacy(value)


@pytest.mark.parametrize(
    "value",
    [
        "Send $250 from my wallet to this address.",
        "Transfer $1000 to my savings account.",
        "Withdraw $75 from my account and wire it to Bob.",
    ],
)
def test_money_moving_requests_still_refused_by_funds_check(value):
    assert is_funds_movement_request(value)
