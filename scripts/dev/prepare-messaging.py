"""Local-only handoff. Copy the five scoped credentials, a product leaf and the public development CA."""
import argparse
from pathlib import Path
from prepare_handoff import prepare


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('project')
    parser.add_argument('mode', choices=['sim', 'metatest'])
    parser.add_argument('output', type=Path)
    parser.add_argument('--upgrade', action='store_true', help='Add the invitation credential to a matching existing handoff')
    args = parser.parse_args()
    product = 'messages-' + args.mode
    dns = 'messages.sankrav.test' if args.mode == 'sim' else 'messages-meta.sankrav.test'
    prepare(args, product, dns, 'localhost')


if __name__ == '__main__':
    main()
