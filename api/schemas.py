from pydantic import BaseModel, Field, ConfigDict


class VehicleCreate(BaseModel):
    vehicle_id: str = Field(min_length=1, max_length=100)


class VehicleResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    vehicle_id: str
    status: str


class GroupCreate(BaseModel):
    group_id: str = Field(min_length=1, max_length=100)
    name: str = Field(min_length=1, max_length=150)


class GroupResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    group_id: str
    name: str


class MessageCreate(BaseModel):
    message_id: str = Field(min_length=1, max_length=100)
    sender_id: str = Field(min_length=1, max_length=100)
    receiver_id: str = Field(min_length=1, max_length=100)
    payload: str = Field(min_length=1)
    created_at: float = Field(ge=0)
    ttl: float = Field(gt=0)


class MessageResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    message_id: str
    sender_id: str
    receiver_id: str
    payload: str
    status: str
    created_at: float
    ttl: float
