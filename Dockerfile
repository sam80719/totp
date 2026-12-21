# ---------- build ----------
FROM golang:1.24-alpine AS build
WORKDIR /src
COPY . .
# 若專案沒有 go.sum，go mod tidy 會自動下載依賴並產生
RUN go mod tidy && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/server ./cmd/server

# ---------- runtime ----------
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/server /server
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/server"]
