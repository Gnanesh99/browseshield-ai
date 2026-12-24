from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

api = FastAPI()
api.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"])


@api.delete("/orders/{order_id}")
def delete_order(order_id: int):
    return {"deleted": order_id}
