import asyncio


async def main():
    process = await asyncio.create_subprocess_shell(input())
    await process.wait()


asyncio.run(main())
