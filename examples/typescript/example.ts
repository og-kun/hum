/**
 * Typed usage of the generated SampleClient.
 *
 * Expects a Hum machine serving the tools in sample.hum at the URL
 * below (POST /hum and POST /hum/stream). The peer runs write_note
 * under its own approval layer; this client only sends envelopes.
 */
import { HumError } from "../../sdk/typescript/hum";
import { SampleClient } from "./client";

async function main(): Promise<void> {
  const client = new SampleClient("http://127.0.0.1:8909", {
    name: "typescript-example",
  });

  // Promise method: arguments and result are typed from the manifest.
  const page: string = await client.fetchUrl({
    url: "https://example.com/",
    timeout: 10,
  });
  console.log(`fetched ${page.length} characters`);

  const hits: unknown[] = await client.searchNotes({
    query: "hum",
    limit: 5,
  });
  console.log(`search returned ${hits.length} notes`);

  // .san write: declared register travels in the envelope; approval
  // is the receiving machine's call, not this client's.
  const written: boolean = await client.writeNote({
    title: "first note",
    body: "hello from the TypeScript SDK",
  });
  console.log(`write_note -> ${written}`);

  // .chan channel: an AsyncGenerator of typed items, as they arrive.
  for await (const item of client.subscribeFeed({ topic: "ante" })) {
    console.log("feed item:", item);
  }
}

main().catch((err: unknown) => {
  if (err instanceof HumError) {
    console.error(`hum error [${err.code}]: ${err.message}`);
    if (err.hint !== undefined) {
      console.error(`hint: ${err.hint}`);
    }
  } else {
    console.error(err);
  }
  throw err;
});
