// The multisig-chain corpus, read through the registry: the rows the multi-signature verify
// and sign faces replay.

import multisigVectors from "../../../go/helpers/testdata/multisig-chain-vectors.json";
import { namedCases } from "./corpus.ts";
import type { MultisigChainVector } from "./requests.ts";

/** The rows of multisig-chain-vectors.json. */
export const multisigChainVectors = (multisigVectors as { vectors: MultisigChainVector[] }).vectors;

/** The row of multisig-chain-vectors.json named `name`; a name with no row throws. */
export function multisigChainRow(name: string): MultisigChainVector {
	return namedCases("multisig-chain", multisigChainVectors, [name])[0].row;
}
