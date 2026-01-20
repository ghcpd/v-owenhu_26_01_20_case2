import argparse

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--path", required=False)
    args = parser.parse_args()
    print("legit", args.path)
