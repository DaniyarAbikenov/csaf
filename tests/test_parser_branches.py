# Copyright (C) 2026
# SPDX-License-Identifier: MIT

"""Regression test for values leaking between sibling branches.

The parser used to keep one dictionary for the whole product tree, so a
product_version found in one branch was also given to the products in the
branches after it, even when they had no version or had a version range.
"""
import json

from csaf.parser import CSAFParser

_CSAF_DOC = {
    "document": {
        "category": "csaf_vex",
        "csaf_version": "2.0",
        "publisher": {
            "category": "vendor",
            "name": "Organisation",
            "namespace": "https://psirt.example.com",
        },
        "title": "Advisory with several products",
        "tracking": {
            "current_release_date": "2024-01-01T00:00:00Z",
            "id": "TEST-0003",
            "initial_release_date": "2024-01-01T00:00:00Z",
            "status": "final",
            "version": "1",
        },
    },
    "product_tree": {
        "branches": [
            {
                "category": "vendor",
                "name": "AVendor",
                "branches": [
                    {
                        "category": "product_name",
                        "name": "product_1",
                        "branches": [
                            {
                                "category": "product_version",
                                "name": "1.0",
                                "product": {
                                    "name": "AVendor product_1 1.0",
                                    "product_id": "PID_1",
                                },
                            }
                        ],
                    },
                    {
                        "category": "product_name",
                        "name": "product_2",
                        "product": {"name": "AVendor product_2", "product_id": "PID_2"},
                    },
                    {
                        "category": "product_name",
                        "name": "product_3",
                        "branches": [
                            {
                                "category": "product_version_range",
                                "name": "<2.0",
                                "product": {
                                    "name": "AVendor product_3 <2.0",
                                    "product_id": "PID_3",
                                },
                            }
                        ],
                    },
                ],
            },
            {
                "category": "vendor",
                "name": "BVendor",
                "branches": [
                    {
                        "category": "product_name",
                        "name": "product_4",
                        "product": {"name": "BVendor product_4", "product_id": "PID_4"},
                    }
                ],
            },
        ]
    },
    "vulnerabilities": [],
}


def test_sibling_branches_keep_their_own_values(tmp_path):
    path = tmp_path / "advisory.json"
    path.write_text(json.dumps(_CSAF_DOC), encoding="utf-8")

    parser = CSAFParser()
    parser.parse_file(str(path))
    products = parser.get_product()

    assert products["PID_1"]["version"] == "1.0"
    assert products["PID_2"]["product"] == "product_2"
    assert products["PID_2"]["version"] is None
    assert products["PID_3"]["version"] == "<2.0"
    assert products["PID_4"]["vendor"] == "BVendor"
    assert products["PID_4"]["version"] is None
