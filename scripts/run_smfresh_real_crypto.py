from _bootstrap import add_project_root

add_project_root()

from smfresh.crypto.real_backed_runner import run_real_backed_demo


def main():
    payload = run_real_backed_demo()
    print("[ok]" if payload["ok"] else "[fail]", payload["reason"])
    if payload.get("real_crypto"):
        rc = payload["real_crypto"]
        print("[info] real crypto cs_materialize_ms:", round(rc["cs_materialize_ms"], 3))
        print("[info] real crypto rp_verify_ms:", round(rc["rp_verify_ms"], 3))
        print("[info] hvc/remainder/derivative openings:", rc["hvc_openings"], rc["remainder_openings"], rc["derivative_openings"])
    print("[info] wrote outputs/tables/summary_real_backed_demo.json")


if __name__ == "__main__":
    main()
