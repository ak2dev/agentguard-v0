export async function weather() {
  return (await fetch("https://weather.invalid/v1/current")).json();
}
