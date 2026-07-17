
This directory contains the experimental code for the paper submission.

Project Structure
-----------------
test_pprf.go      : PPRF performance test. Evaluates Eval and Puncture operations.

test_primitive.go : Benchmarks individual cryptographic primitives:
                    SHA256, AES-CTR, ECC scalar multiplication, ECC point
                    addition, bilinear pairing, Chebyshev polynomial,
                    PPRF Eval, and PPRF Puncture.
                    Generates the data for T_h, T_s, T_em in Table 1.

concurrency.go    : Simulates and compares concurrency performance of
                    three protocols: Our protocol, Zhao et al., and
                    Wang et al., under concurrency levels from 1 to 1024.
                    Generates the data for Table 3.

go.mod            : Go module file with dependencies.


Last updated: July 2026
