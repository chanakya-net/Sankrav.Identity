"""Create a local Garage-only handoff for the public browser host and private receiver."""
import argparse
from pathlib import Path
from prepare_handoff import prepare


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('project')
    parser.add_argument('output', type=Path)
    parser.set_defaults(upgrade=False)
    prepare(parser.parse_args(), 'garage', 'garage.sankrav.test', 'garage-receiver.sankrav.test')


if __name__ == '__main__':
    main()
