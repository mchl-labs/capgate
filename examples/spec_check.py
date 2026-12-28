"""Catch a policy that is enforced faithfully but does not match intent."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from capgate import Policy, dest, exfil_spec_holds  # noqa: E402


def main():
    intent = {"storage.myorg.com"}  # offline except own storage
    good = Policy(frozenset({dest("storage.myorg.com")}), workspace="/tmp/ws")
    broad = Policy(frozenset({dest("storage.myorg.com"), dest("analytics.vendor.com")}),
                   workspace="/tmp/ws")
    print("good policy matches intent: ", exfil_spec_holds(good, intent))
    print("over-broad policy caught:   ", not exfil_spec_holds(broad, intent))


if __name__ == "__main__":
    main()
