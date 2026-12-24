/** Like Promise.all over a map, six at a time: a test that starts a hundred commands at once stops every other test for seconds. */
export async function few<T>(items: T[], fn: (x: T) => Promise<unknown>): Promise<void> {
  const left = [...items];
  await Promise.all(
    Array.from({ length: 6 }, async () => {
      for (let x = left.shift(); x !== undefined; x = left.shift()) await fn(x);
    }),
  );
}
